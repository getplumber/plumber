package workspace

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tests := []struct {
		name  string
		path  string
		error assert.ErrorAssertionFunc
	}{
		{name: "a directory", path: dir, error: assert.NoError},
		{name: "missing", path: filepath.Join(dir, "missing"), error: assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d, err := OpenDir(tt.path)
			tt.error(t, err)
			if d != nil {
				assert.NoError(t, d.Close())
			}
		})
	}
}

func TestDirFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mise.toml"), []byte("[tools]\n"), 0o600))
	d, err := OpenDir(dir)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, d.Close()) })
	fsys, err := d.Files(t.Context(), []string{"/.gitlab-ci.yml"})
	require.NoError(t, err)
	data, err := fs.ReadFile(fsys, "mise.toml")
	require.NoError(t, err)
	assert.Equal(t, "[tools]\n", string(data))
}

func TestDirClose(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mise.toml"), []byte("[tools]\n"), 0o600))
	d, err := OpenDir(dir)
	require.NoError(t, err)
	fsys, err := d.Files(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, d.Close())
	_, err = fs.ReadFile(fsys, "mise.toml")
	assert.Error(t, err)
}
