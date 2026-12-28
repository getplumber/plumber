package github

import (
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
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
				got = append(got, w.Plumber.Path)
			}
			assert.Equal(t, tt.want.workflows, got)
			var invalid []string
			for _, file := range in.Invalid {
				invalid = append(invalid, file.String())
			}
			assert.Equal(t, tt.want.invalid, invalid)
		})
	}
}
