package ci

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type unreadable struct{ fstest.MapFS }

func (unreadable) ReadFile(name string) ([]byte, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

func errorContains(part string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, part, msgAndArgs...)
	}
}

func TestInputProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name string
		ci   *model.Config
		want want
	}{
		{name: "no problem", ci: &model.Config{Path: ".gitlab-ci.yml"}},
		{
			name: "each problem with the path of the file",
			ci: &model.Config{
				Path:     ".gitlab-ci.yml",
				Problems: []yamldoc.Problem{{Line: 3, Message: "x"}, {Line: 1, Message: "y"}},
			},
			want: want{problems: []string{".gitlab-ci.yml: line 3: x", ".gitlab-ci.yml: line 1: y"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{CI: tt.ci}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs  []model.Job
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		files fs.FS
		want  want
	}{
		{
			name:  "jobs of .gitlab-ci.yml",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: node:22\ntest: [x]\n")}, "other.yml": {Data: []byte("lint: {}\n")}},
			want: want{
				jobs: []model.Job{{
					Name: "build", Line: 1, Image: &model.Image{Ref: "node:22", Line: 2}, InheritDefaultImage: true,
				}},
				error: assert.NoError,
			},
		},
		{
			name:  "no CI file is a configuration without a job",
			files: fstest.MapFS{},
			want:  want{jobs: []model.Job{}, error: assert.NoError},
		},
		{
			name:  "invalid YAML",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build: [\n")}},
			want:  want{error: errorContains("parse .gitlab-ci.yml")},
		},
		{name: "unreadable", files: unreadable{}, want: want{error: errorContains("read .gitlab-ci.yml: open .gitlab-ci.yml: permission denied")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, err := Load(tt.files)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			assert.Equal(t, ConfigPath, in.CI.Path)
			assert.Equal(t, tt.want.jobs, in.CI.Jobs)
		})
	}
}
