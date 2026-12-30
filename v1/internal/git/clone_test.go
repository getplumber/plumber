package git

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/git/gittest"
)

func TestAuthEnv(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		auth Auth
		want []string
	}{
		{
			name: "no token",
			want: []string{
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=2",
				"GIT_CONFIG_KEY_0=http.lowSpeedLimit", "GIT_CONFIG_VALUE_0=1000",
				"GIT_CONFIG_KEY_1=http.lowSpeedTime", "GIT_CONFIG_VALUE_1=60",
			},
		},
		{
			name: "token",
			auth: Auth{User: "x-access-token", Token: "t0k"},
			want: []string{
				"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_COUNT=3",
				"GIT_CONFIG_KEY_0=http.lowSpeedLimit", "GIT_CONFIG_VALUE_0=1000",
				"GIT_CONFIG_KEY_1=http.lowSpeedTime", "GIT_CONFIG_VALUE_1=60",
				"GIT_CONFIG_KEY_2=http.extraHeader", "GIT_CONFIG_VALUE_2=Authorization: Basic eC1hY2Nlc3MtdG9rZW46dDBr",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.auth.env())
		})
	}
}

func TestConfigVariable(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want bool
	}{
		{name: "GIT_CONFIG_COUNT", want: true},
		{name: "GIT_CONFIG_KEY_0", want: true},
		{name: "GIT_CONFIG_VALUE_3", want: true},
		{name: "GIT_CONFIG_PARAMETERS", want: true},
		{name: "GIT_CONFIG_GLOBAL", want: true},
		{name: "HOME"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, configVariable(tt.name))
		})
	}
}

func remote(t *testing.T) (url, sha string) {
	t.Helper()
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	gittest.Run(t, dir, "config", "uploadpack.allowFilter", "true")
	gittest.Run(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	sha = commit(t, dir, map[string]string{
		".github/workflows/ci.yml": "on: push\n",
		".gitlab-ci.yml":           "job: {}\n",
		"src/main.go":              "package main\n",
		"mise.toml":                "[tools]\n",
	})
	commit(t, dir, map[string]string{"later.txt": "x"})
	return "file://" + dir, sha
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	var got []string
	err := fs.WalkDir(os.DirFS(dir), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path == ".git" {
			return fs.SkipDir
		}
		if !d.IsDir() {
			got = append(got, path)
		}
		return nil
	})
	require.NoError(t, err)
	slices.Sort(got)
	return got
}

func TestSparseClone(t *testing.T) {
	gittest.Isolate(t)
	url, sha := remote(t)
	tests := []struct {
		name  string
		paths []string
		want  []string
	}{
		{
			name:  "workflows and mise",
			paths: []string{"/.github/workflows/*.yml", "/mise.toml"},
			want:  []string{".github/workflows/ci.yml", "mise.toml"},
		},
		{
			name:  "GitLab CI",
			paths: []string{"/.gitlab-ci.yml"},
			want:  []string{".gitlab-ci.yml"},
		},
		{name: "nothing matches", paths: []string{"/missing"}},
	}
	global := filepath.Join(t.TempDir(), "gitconfig")
	require.NoError(t, os.WriteFile(global, []byte("[url \"file:///nowhere/\"]\n\tinsteadOf = "+url+"\n"), 0o600))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GIT_CONFIG_GLOBAL", global)
			t.Setenv("GIT_CONFIG_COUNT", "1")
			t.Setenv("GIT_CONFIG_KEY_0", "core.sparseCheckout")
			t.Setenv("GIT_CONFIG_VALUE_0", "false")
			c, err := SparseClone(t.Context(), Remote{URL: url, Commit: sha, Auth: Auth{User: "u", Token: "t"}}, tt.paths)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			assert.Equal(t, tt.want, files(t, c.Dir()))
			assert.Equal(t, sha, gittest.Run(t, c.Dir(), "rev-parse", "HEAD"))
		})
	}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestSparseCloneSymlinks(t *testing.T) {
	gittest.Isolate(t)
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	gittest.Run(t, dir, "config", "uploadpack.allowFilter", "true")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "actions"), 0o750))
	for name, target := range map[string]string{"actions/build": "../tools/build", "actions/x b*": "../tools/build"} {
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}
	sha := commit(t, dir, map[string]string{"tools/build/action.yml": "runs: {}\n", "actions/x bc": "x", "src/main.go": "package main\n"})
	c, err := SparseClone(t.Context(), Remote{URL: "file://" + dir, Commit: sha}, []string{"action.yml"})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, c.Close()) })
	assert.Equal(t, []string{"actions/build", "actions/x b*", "tools/build/action.yml"}, files(t, c.Dir()))
	data, err := fs.ReadFile(c.FS(), "actions/build/action.yml")
	require.NoError(t, err)
	assert.Equal(t, "runs: {}\n", string(data))
}

func TestParseTree(t *testing.T) {
	t.Parallel()
	type want struct {
		files   []string
		links   []string
		modules []string
	}
	tests := []struct {
		name string
		tree string
		want want
	}{
		{
			name: "files in order, and the links among them",
			tree: "100644 blob 1\tci.yml\x00120000 blob 2\tx [b]\x00120000 blob 3\ta/link\x00160000 commit 4\tlib",
			want: want{files: []string{"a/link", "ci.yml", "x [b]"}, links: []string{"x [b]", "a/link"}, modules: []string{"lib"}},
		},
		{name: "empty tree"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files, links, modules := parseTree(tt.tree)
			assert.Equal(t, tt.want, want{files: files, links: links, modules: modules})
		})
	}
}

func TestLiteral(t *testing.T) {
	t.Parallel()
	assert.Equal(t, `/x\ \[b]\*\?\\`, literal(`x [b]*?\`))
}

func TestSparseCloneFails(t *testing.T) {
	gittest.Isolate(t)
	url, _ := remote(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	_, err := SparseClone(t.Context(), Remote{URL: url, Commit: "0123456789abcdef0123456789abcdef01234567"}, []string{"/x"})
	require.ErrorContains(t, err, "at 0123456789abcdef0123456789abcdef01234567: git fetch: exit status 128")
	left, err := os.ReadDir(tmp)
	require.NoError(t, err)
	assert.Empty(t, left)
}

func TestSparseCloneWithoutTempDir(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	_, err := SparseClone(t.Context(), Remote{URL: "file:///nowhere", Commit: "abc"}, nil)
	require.ErrorContains(t, err, "clone file:///nowhere:")
}
