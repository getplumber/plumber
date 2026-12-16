package actions

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/actions/model"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

type unreadable struct{ fstest.MapFS }

func (u unreadable) Open(name string) (fs.File, error) {
	if info, err := fs.Stat(u.MapFS, name); err == nil && info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return u.MapFS.Open(name)
}

func (unreadable) ReadFile(name string) ([]byte, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

func TestInputProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		invalid   []string
		want      want
	}{
		{name: "no workflow"},
		{name: "no problem", workflows: []*model.Workflow{{Path: "a.yml"}}},
		{
			name: "each problem with the path of its workflow",
			workflows: []*model.Workflow{
				{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}, {Line: 5, Message: "y"}}},
				{Path: "b.yml"},
				{Path: "c.yml", Problems: []yamldoc.Problem{{Line: 1, Message: "z"}}},
			},
			want: want{problems: []string{"a.yml: line 2: x", "a.yml: line 5: y", "c.yml: line 1: z"}},
		},
		{
			name:      "invalid files after the problems",
			workflows: []*model.Workflow{{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}},
			invalid:   []string{"parse b.yml: yaml: line 1: bad"},
			want:      want{problems: []string{"a.yml: line 2: x", "parse b.yml: yaml: line 1: bad"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{Workflows: tt.workflows, invalid: tt.invalid}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		workflows []string
		invalid   []string
		error     assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		files fs.FS
		want  want
	}{
		{
			name: ".yml and .yaml files of .github/workflows, sorted",
			files: fstest.MapFS{
				".github/workflows/release.yaml": {Data: []byte("jobs:\n  a: 1\n")},
				".github/workflows/ci.yml":       {Data: []byte("jobs:\n  build:\n    container: node:22\n")},
				".github/workflows/README.md":    {Data: []byte("x")},
				".github/workflows/sub/x.yml":    {Data: []byte("jobs: {}\n")},
				".github/workflows/link.yml":     {Data: []byte("../x"), Mode: fs.ModeSymlink},
				".github/dependabot.yml":         {Data: []byte("version: 2\n")},
			},
			want: want{workflows: []string{".github/workflows/ci.yml", ".github/workflows/release.yaml"}, error: assert.NoError},
		},
		{name: "no workflow is an empty list", files: fstest.MapFS{}, want: want{workflows: []string{}, error: assert.NoError}},
		{
			name: "invalid YAML left out, the other workflows kept",
			files: fstest.MapFS{
				".github/workflows/broken.yml": {Data: []byte("jobs: [\n")},
				".github/workflows/ci.yml":     {Data: []byte("jobs:\n  build:\n    container: node:22\n")},
			},
			want: want{
				workflows: []string{".github/workflows/ci.yml"},
				invalid:   []string{"parse .github/workflows/broken.yml: yaml: line 1: did not find expected node content"},
				error:     assert.NoError,
			},
		},
		{
			name:  "unreadable workflow",
			files: unreadable{fstest.MapFS{".github/workflows/ci.yml": {}}},
			want:  want{error: errorContains("read .github/workflows/ci.yml: open .github/workflows/ci.yml: permission denied")},
		},
		{
			name:  "workflows dir is a file",
			files: fstest.MapFS{".github/workflows": {Data: []byte("x")}},
			want:  want{error: errorContains("read .github/workflows")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, err := Load(tt.files)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.NotNil(t, in.Workflows, "Workflows is nil, want a list: the policy input has no null")
			got := []string{}
			for _, w := range in.Workflows {
				got = append(got, w.Path)
			}
			assert.Equal(t, tt.want.workflows, got)
			assert.Equal(t, tt.want.invalid, in.invalid)
		})
	}
}
