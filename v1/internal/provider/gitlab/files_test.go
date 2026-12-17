package gitlab

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sandbox(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git isn't on PATH")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)
	out, err := exec.CommandContext(t.Context(), "git", full...).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func remote(t *testing.T, files map[string]string) (url, sha string) {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "config", "uploadpack.allowFilter", "true")
	gitIn(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", "c")
	return "file://" + dir, gitIn(t, dir, "rev-parse", "HEAD")
}

//nolint:paralleltest // sandbox sets the git variables, which forbids t.Parallel
func TestClientFiles(t *testing.T) {
	sandbox(t)
	url, sha := remote(t, map[string]string{".gitlab-ci.yml": "build: {}\n", "src/main.go": "package main\n"})
	srv, _ := server(t, projectRoutes("", sha))
	var logs bytes.Buffer
	c := testClient(srv, &logs, "")
	c.CloneURL = url
	fsys, err := c.Files(t.Context(), []string{"/.gitlab-ci.yml"})
	require.NoError(t, err)
	data, err := fs.ReadFile(fsys, ".gitlab-ci.yml")
	require.NoError(t, err)
	assert.Equal(t, "build: {}\n", string(data))
	assert.Contains(t, logs.String(), `"message":"cloned"`)
	_, err = fs.Stat(fsys, "src/main.go")
	require.ErrorIs(t, err, fs.ErrNotExist)
	dir := c.sess.clone.Dir()
	require.NoError(t, c.Close())
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestClientFilesFails(t *testing.T) {
	sandbox(t)
	url, _ := remote(t, map[string]string{"f": "x"})
	tests := []struct {
		name   string
		token  string
		routes map[string]route
		error  string
	}{
		{name: "no token", error: "GitLab needs a token: export GITLAB_TOKEN"},
		{name: "ref not resolved", token: "t", error: "project g/p not found, or the token can't read it"},
		{
			name:   "commit not in the repository",
			token:  "t",
			routes: projectRoutes("", "0123456789abcdef0123456789abcdef01234567"),
			error:  "read g/p: clone " + url + " at 0123456789abcdef0123456789abcdef01234567: git fetch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GITLAB_TOKEN", "")
			srv, _ := server(t, tt.routes)
			c := testClient(srv, &bytes.Buffer{}, "")
			c.Token = tt.token
			c.CloneURL = url
			_, err := c.Files(t.Context(), []string{"/f"})
			require.ErrorContains(t, err, tt.error)
			assert.NoError(t, c.Close())
		})
	}
}

func TestClientCloneURL(t *testing.T) {
	t.Parallel()
	c, err := New(zerolog.Nop(), "gitlab.example.com:8443", "g/s/p", "")
	require.NoError(t, err)
	assert.Equal(t, "https://gitlab.example.com:8443/g/s/p.git", c.cloneURL())
}
