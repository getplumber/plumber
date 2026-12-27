package mise

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		mode := fs.FileMode(0o600)
		if strings.HasPrefix(content, "#!") {
			mode = 0o700
		}
		require.NoError(t, os.WriteFile(p, []byte(content), mode))
	}
}

func checkout(t *testing.T, files, links map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, files)
	for name, target := range links {
		p := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o750))
		require.NoError(t, os.Symlink(filepath.FromSlash(target), p))
	}
	return dir
}

func repository(t *testing.T, files, links map[string]string) fs.FS {
	t.Helper()
	root, err := os.OpenRoot(checkout(t, files, links))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, root.Close()) })
	return root.FS()
}

func TestWalk(t *testing.T) {
	t.Parallel()
	type want struct {
		configs []string
		linked  []string
		unread  []string
	}
	tests := []struct {
		name  string
		files map[string]string
		links map[string]string
		want  want
	}{
		{name: "empty repository"},
		{
			name:  "every config, in any folder",
			files: map[string]string{"mise.toml": "", "packages/api/mise.toml": "", ".config/mise/config.toml": "", "README.md": ""},
			want:  want{configs: []string{".config/mise/config.toml", "mise.toml", "packages/api/mise.toml"}},
		},
		{
			name: "folders of someone else",
			files: map[string]string{
				"node_modules/a/mise.toml": "", "vendor/a/mise.toml": "", ".cache/mise.toml": "",
				"other/.git/HEAD": "", "other/mise.toml": "",
			},
		},
		{
			name:  "a linked folder is read under its own name",
			files: map[string]string{"shared/config.toml": ""},
			links: map[string]string{"app/.mise": "../shared"},
			want:  want{configs: []string{"app/.mise/config.toml"}, linked: []string{"app/.mise"}},
		},
		{
			name:  "a file found twice through a link counts once",
			files: map[string]string{"a/mise.toml": ""},
			links: map[string]string{"b": "a", "c": "a"},
			want:  want{configs: []string{"a/mise.toml"}},
		},
		{
			name:  "a folder linked under two names is read as a mise folder too",
			files: map[string]string{"shared/config.toml": ""},
			links: map[string]string{"a": "shared", "b/.mise": "../shared"},
			want:  want{configs: []string{"b/.mise/config.toml"}, linked: []string{"b/.mise"}},
		},
		{
			name:  "a loop ends",
			files: map[string]string{"mise.toml": "", "a/mise.toml": ""},
			links: map[string]string{"a/up": ".."},
			want:  want{configs: []string{"a/mise.toml", "mise.toml"}},
		},
		{
			name:  "a config that is a link",
			files: map[string]string{"mise.toml": ""},
			links: map[string]string{"a/mise.toml": "../mise.toml"},
			want:  want{configs: []string{"a/mise.toml", "mise.toml"}, linked: []string{"a/mise.toml"}},
		},
		{
			name:  "a lockfile that is a link, in a folder with a star in its name",
			links: map[string]string{"x*/mise.ci.lock": "../locks/ci"},
			want:  want{linked: []string{`x\*/mise.ci.lock`}},
		},
		{
			name:  "a mise folder that can't be followed",
			links: map[string]string{".mise": "gone", "docs": "gone", "vendor": "gone", "a/.config": "../../outside"},
			want:  want{linked: []string{".mise", "a/.config"}, unread: []string{".mise", "a/.config"}},
		},
		{
			name:  "a config that can't be followed, beside a link to one that can",
			files: map[string]string{"shared/.mise/config.toml": ""},
			links: map[string]string{"shared/mise.toml": "gone", "app": "shared", "file": "shared/.mise/config.toml"},
			want:  want{configs: []string{"app/mise.toml", "shared/.mise/config.toml", "shared/mise.toml"}, linked: []string{"shared/mise.toml", "app/mise.toml"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			configs, linked, files := walk(repository(t, tt.files, tt.links))
			assert.Equal(t, tt.want.configs, configs)
			assert.Equal(t, tt.want.linked, linked)
			var unread []string
			for _, f := range files {
				unread = append(unread, f.Path)
			}
			assert.Equal(t, tt.want.unread, unread)
		})
	}
}

func TestWalkClosedFolder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mise.toml"), nil, 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "closed"), 0o000))
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".mise"), 0o000))
	configs, _, unread := walk(os.DirFS(dir))
	assert.Equal(t, []string{"mise.toml"}, configs)
	require.Len(t, unread, 1)
	assert.Equal(t, ".mise", unread[0].Path)
}
