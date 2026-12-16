package github

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/provider/snapshot"
)

func TestDiskFetch(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
		files map[string][]byte
	}
	tests := []struct {
		name  string
		files map[string]string
		setup func(t *testing.T, root string)
		root  string
		want  want
	}{
		{name: "no workflows directory", want: want{error: assert.NoError, files: map[string][]byte{}}},
		{
			name: "yml and yaml files",
			files: map[string]string{
				".github/workflows/ci.yml":       "on: push",
				".github/workflows/release.yaml": "on: release",
				".github/workflows/notes.md":     "x",
				".github/workflows/sub/deep.yml": "on: push",
				".github/dependabot.yml":         "version: 2",
			},
			want: want{error: assert.NoError, files: map[string][]byte{
				".github/workflows/ci.yml":       []byte("on: push"),
				".github/workflows/release.yaml": []byte("on: release"),
			}},
		},
		{
			name:  "symlink left out",
			files: map[string]string{"outside.yml": "on: push"},
			setup: func(t *testing.T, root string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(filepath.Join(root, ".github", "workflows"), 0o750))
				require.NoError(t, os.Symlink(filepath.Join(root, "outside.yml"), filepath.Join(root, ".github", "workflows", "link.yml")))
			},
			want: want{error: assert.NoError, files: map[string][]byte{}},
		},
		{
			name:  "workflows path is a file",
			files: map[string]string{".github/workflows": "x"},
			want:  want{error: errorContains("read .github/workflows")},
		},
		{name: "missing clone", root: "missing", want: want{error: errorContains("open the clone at")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			for name, content := range tt.files {
				p := filepath.Join(root, filepath.FromSlash(name))
				require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
				require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
			}
			if tt.setup != nil {
				tt.setup(t, root)
			}
			got, err := (&disk{root: filepath.Join(root, tt.root)}).Fetch(t.Context())
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.Equal(t, &snapshot.Snapshot{Files: tt.want.files}, got)
		})
	}
}
