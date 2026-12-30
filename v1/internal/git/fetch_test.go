package git

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/git/gittest"
)

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestCloneFetch(t *testing.T) {
	gittest.Isolate(t)
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	gittest.Run(t, dir, "config", "uploadpack.allowFilter", "true")
	gittest.Run(t, dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	for name, target := range map[string]string{".mise": "shared", "tasks/lint": "../scripts/lint.sh", "apps/a": "../real", "[id]/l": "../real", "tasks/abs": "/etc", "tasks/out": "../../x"} {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o750))
		require.NoError(t, os.Symlink(target, filepath.Join(dir, name)))
	}
	commit(t, dir, map[string]string{
		"mise.toml": "", "shared/config.toml": "", "shared/deep/x": "", "scripts/lint.sh": "", "scripts/other.sh": "",
		"tasks/build": "", "ci/a.toml": "x = 1\n", "ci/b/c.toml": "", "pkg/a/tasks/x": "", "pkg/a/main.go": "", "x [y]*/f": "", "x y/f": "", "z\nz/f": "", "real/t.toml": "", "real/deep/x.sh": "",
	})
	gittest.Run(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+gittest.Run(t, dir, "rev-parse", "HEAD")+",lib")
	gittest.Run(t, dir, "commit", "-q", "-m", "module")
	sha := gittest.Run(t, dir, "rev-parse", "HEAD")
	cloned := []string{".mise", "[id]/l", "apps/a", "mise.toml", "tasks/abs", "tasks/lint", "tasks/out"}
	type want struct {
		files   []string
		refused []string
	}
	tests := []struct {
		name    string
		globs   []string
		fetched int
		want    want
	}{
		{name: "nothing asked"},
		{name: "nothing there", globs: []string{"gone", "../out", "gone/*", "mise.toml"}},
		{name: "a linked folder", globs: []string{".mise"}, want: want{files: []string{"shared/config.toml", "shared/deep/x"}}},
		{name: "a file under a linked folder", globs: []string{".mise/config.toml"}, want: want{files: []string{"shared/config.toml"}}},
		{name: "a folder and what its links lead to", globs: []string{"tasks", "tasks"}, want: want{files: []string{"scripts/lint.sh", "tasks/build"}}},
		{name: "a star stays in its folder", globs: []string{"ci/*.toml"}, want: want{files: []string{"ci/a.toml"}}},
		{name: "two stars, and what a matched folder holds", globs: []string{"**/tasks", "pkg/{a,b}"}, want: want{files: []string{"pkg/a/tasks/x", "scripts/lint.sh", "tasks/build"}}},
		{name: "a glob below a link", globs: []string{".mise/*.toml"}, want: want{files: []string{"shared/config.toml"}}},
		{name: "a quoted name", globs: []string{`x \[y\]\*`}, want: want{files: []string{"x [y]*/f"}}},
		{name: "links a star goes through", globs: []string{"apps/*/*.toml"}, want: want{files: []string{"real/t.toml"}}},
		{name: "links two stars go through", globs: []string{"apps/**/deep/*.sh"}, want: want{files: []string{"real/deep/x.sh"}}},
		{name: "a link in a folder whose name is quoted", globs: []string{`\[id\]/l/t.toml`}, want: want{files: []string{"real/t.toml"}}},
		{name: "what can't be asked", globs: []string{"ci/[", "z\nz", "lib/tasks"}, want: want{refused: []string{"ci/[", "z\nz", "lib/tasks"}}},
		{name: "too much at once", globs: []string{"scripts", ".", "tasks", "."}, fetched: maxFetched - 3, want: want{files: []string{"scripts/lint.sh", "scripts/other.sh"}, refused: []string{".", "tasks", "."}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := SparseClone(t.Context(), Remote{URL: "file://" + dir, Commit: sha}, []string{"mise.toml"})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, c.Close()) })
			c.fetched = tt.fetched
			refused, err := c.Fetch(t.Context(), tt.globs)
			require.NoError(t, err)
			assert.Equal(t, tt.want.refused, refused)
			assert.ElementsMatch(t, append(tt.want.files, cloned...), files(t, c.Dir()))
		})
	}
	t.Run("the whole repository", func(t *testing.T) {
		c, err := SparseClone(t.Context(), Remote{URL: "file://" + dir, Commit: sha}, []string{"mise.toml"})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, c.Close()) })
		_, err = c.Fetch(t.Context(), []string{"."})
		require.NoError(t, err)
		assert.Len(t, files(t, c.Dir()), 21)
	})
	t.Run("the server is gone", func(t *testing.T) {
		c, err := SparseClone(t.Context(), Remote{URL: "file://" + dir, Commit: sha}, []string{"mise.toml"})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, c.Close()) })
		require.NoError(t, os.Rename(dir, dir+"-moved"))
		_, err = c.Fetch(t.Context(), []string{"ci"})
		require.ErrorContains(t, err, "fetch more files: git sparse-checkout: exit status")
	})
}

func TestCloneFetchWithoutClone(t *testing.T) {
	t.Parallel()
	c := &Clone{dir: filepath.Join(t.TempDir(), "gone"), files: []string{"a"}}
	_, err := c.Fetch(t.Context(), []string{"a"})
	assert.ErrorContains(t, err, "fetch more files: open ")
}

func TestCloneFetchManySearches(t *testing.T) {
	t.Parallel()
	c := &Clone{files: []string{"a"}, searches: maxSearches}
	refused, err := c.Fetch(t.Context(), []string{"*.toml", "b"})
	require.NoError(t, err)
	assert.Equal(t, []string{"*.toml"}, refused)
}
