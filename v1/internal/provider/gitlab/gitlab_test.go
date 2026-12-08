package gitlab

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/provider/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/provider/yamldoc"
)

// files is a commit's files, by path.
type files map[string]string

func (f files) ReadFile(name string) ([]byte, error) {
	s, ok := f[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

// failing fails every ReadFile.
type failing struct{}

func (failing) ReadFile(string) ([]byte, error) { return nil, errors.New("read") }

// errorContains checks that the message of the error contains part.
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
			in := &Gitlab{CI: tt.ci}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs  []model.Job // never nil
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		files Files
		want  want
	}{
		{
			name:  "jobs of .gitlab-ci.yml",
			files: files{".gitlab-ci.yml": "build:\n  image: node:22\ntest: [x]\n", "other.yml": "lint: {}\n"},
			want: want{
				jobs: []model.Job{{
					Name: "build", Line: 1, Image: &model.Image{Ref: "node:22", Line: 2}, InheritDefaultImage: true,
				}},
				error: assert.NoError,
			},
		},
		{
			name:  "no CI file is a configuration without a job",
			files: files{},
			want:  want{jobs: []model.Job{}, error: assert.NoError},
		},
		{
			name:  "invalid YAML",
			files: files{".gitlab-ci.yml": "build: [\n"},
			want:  want{error: errorContains("parse .gitlab-ci.yml")},
		},
		{name: "failing ReadFile", files: failing{}, want: want{error: errorContains("read")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, err := Load(tt.files)
			if !tt.want.error(t, err) || err != nil {
				return
			}
			assert.Equal(t, CIConfigPath, in.CI.Path)
			assert.Equal(t, tt.want.jobs, in.CI.Jobs)
		})
	}
}

func TestProvider(t *testing.T) {
	t.Parallel()
	type want struct {
		provider string
	}
	tests := []struct {
		name string
		doc  *Gitlab
		want want
	}{
		{name: "gitlab", doc: &Gitlab{}, want: want{provider: "gitlab"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.provider, tt.doc.Provider())
		})
	}
}
