package workspace

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/git/gittest"
)

type source struct {
	remote git.Remote
	err    error
	calls  int
}

func (*source) String() string { return "example.com/g/p" }

func (s *source) Remote(context.Context) (git.Remote, error) {
	s.calls++
	return s.remote, s.err
}

func repository(t *testing.T, files map[string]string) git.Remote {
	t.Helper()
	dir := t.TempDir()
	gittest.Run(t, dir, "init", "-q")
	gittest.Run(t, dir, "config", "uploadpack.allowFilter", "true")
	gittest.Run(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	gittest.Run(t, dir, "add", "-A")
	gittest.Run(t, dir, "commit", "-q", "-m", "c")
	return git.Remote{URL: "file://" + dir, Commit: gittest.Run(t, dir, "rev-parse", "HEAD")}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestCloneFiles(t *testing.T) {
	gittest.Isolate(t)
	remote := repository(t, map[string]string{".gitlab-ci.yml": "build: {}\n", "src/main.go": "package main\n"})
	type want struct {
		error assert.ErrorAssertionFunc
		files []string
		log   string
	}
	tests := []struct {
		name   string
		source *source
		paths  []string
		want   want
	}{
		{
			name:   "the paths asked",
			source: &source{remote: remote},
			paths:  []string{"/.gitlab-ci.yml"},
			want:   want{error: assert.NoError, files: []string{".gitlab-ci.yml"}, log: `"message":"cloned"`},
		},
		{
			name:   "no path: nothing cloned",
			source: &source{remote: remote},
			want:   want{error: assert.NoError},
		},
		{
			name:   "the remote fails",
			source: &source{err: errors.New("no token")},
			paths:  []string{"/.gitlab-ci.yml"},
			want:   want{error: assert.Error},
		},
		{
			name:   "the commit isn't in the repository",
			source: &source{remote: git.Remote{URL: remote.URL, Commit: "0123456789abcdef0123456789abcdef01234567"}},
			paths:  []string{"/.gitlab-ci.yml"},
			want:   want{error: assert.Error},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			c := NewClone(zerolog.New(&logs).Level(zerolog.DebugLevel), tt.source)
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			fsys, err := c.Files(t.Context(), tt.paths)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			var files []string
			require.NoError(t, fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() && !strings.HasPrefix(path, ".git/") {
					files = append(files, path)
				}
				return err
			}))
			assert.Equal(t, tt.want.files, files)
			assert.Contains(t, logs.String(), tt.want.log)
			assert.Contains(t, logs.String(), "analyzing "+tt.source.String()+" at commit "+remote.Commit[:8]+`"`)
		})
	}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestCloneFilesOnce(t *testing.T) {
	gittest.Isolate(t)
	s := &source{remote: repository(t, map[string]string{"mise.toml": "[tools]\n"})}
	c := NewClone(zerolog.Nop(), s)
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
	for range 2 {
		_, err := c.Files(t.Context(), []string{"/mise.toml"})
		require.NoError(t, err)
	}
	assert.Equal(t, 1, s.calls)
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestCloneClose(t *testing.T) {
	gittest.Isolate(t)
	c := NewClone(zerolog.Nop(), &source{remote: repository(t, map[string]string{"mise.toml": "[tools]\n"})})
	require.NoError(t, c.Close())
	_, err := c.Files(t.Context(), []string{"/mise.toml"})
	require.NoError(t, err)
	dir := c.clone.Dir()
	require.NoError(t, c.Close())
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestCloneTracked(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"a"}, (&Clone{}).Tracked(t.Context(), []string{"a"}))
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestCloneFetch(t *testing.T) {
	gittest.Isolate(t)
	remote := repository(t, map[string]string{"mise.toml": "[tools]\n", "tasks/a": "x"})
	c := NewClone(zerolog.Nop(), &source{remote: remote})
	refused, err := c.Fetch(t.Context(), []string{"tasks"})
	require.NoError(t, err)
	assert.Empty(t, refused)
	fsys, err := c.Files(t.Context(), []string{"/mise.toml"})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
	_, err = c.Fetch(t.Context(), []string{"tasks"})
	require.NoError(t, err)
	data, err := fs.ReadFile(fsys, "tasks/a")
	require.NoError(t, err)
	assert.Equal(t, "x", string(data))
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.Fetch(canceled, []string{"mise.toml", "tasks"})
	require.NoError(t, err)
}
