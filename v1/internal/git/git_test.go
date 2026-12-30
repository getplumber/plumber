package git

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/git/gittest"
)

func realDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func commit(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	gittest.Run(t, dir, "add", "-A")
	gittest.Run(t, dir, "commit", "-q", "-m", "c")
	return gittest.Run(t, dir, "rev-parse", "HEAD")
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestOpen(t *testing.T) {
	gittest.Isolate(t)
	type want struct {
		error error
	}
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string) (open, root string)
		want  want
	}{
		{
			name: "clone",
			setup: func(t *testing.T, dir string) (string, string) {
				t.Helper()
				gittest.Run(t, dir, "init", "-q")
				return dir, dir
			},
		},
		{
			name: "subdirectory of a clone",
			setup: func(t *testing.T, dir string) (string, string) {
				t.Helper()
				gittest.Run(t, dir, "init", "-q")
				sub := filepath.Join(dir, "a", "b")
				require.NoError(t, os.MkdirAll(sub, 0o750))
				return sub, dir
			},
		},
		{
			name: "worktree",
			setup: func(t *testing.T, dir string) (string, string) {
				t.Helper()
				main := filepath.Join(dir, "main")
				require.NoError(t, os.Mkdir(main, 0o750))
				gittest.Run(t, main, "init", "-q")
				commit(t, main, map[string]string{"f": "x"})
				wt := filepath.Join(dir, "wt")
				gittest.Run(t, main, "worktree", "add", "-q", wt)
				return wt, wt
			},
		},
		{
			name: "not a clone",
			setup: func(t *testing.T, dir string) (string, string) {
				t.Helper()
				t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(dir))
				return dir, ""
			},
			want: want{error: ErrNotClone},
		},
		{
			name: "bare clone",
			setup: func(t *testing.T, dir string) (string, string) {
				t.Helper()
				gittest.Run(t, dir, "init", "-q", "--bare")
				return dir, ""
			},
			want: want{error: ErrNotClone},
		},
	}
	for _, tt := range tests { //nolint:paralleltest // t.Setenv forbids t.Parallel
		t.Run(tt.name, func(t *testing.T) {
			open, root := tt.setup(t, realDir(t))
			got, err := Open(t.Context(), open)
			if tt.want.error != nil {
				require.ErrorIs(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, root, got.Root())
		})
	}
}

func TestOpenWithoutGit(t *testing.T) {
	t.Setenv("PATH", "")
	_, err := Open(t.Context(), t.TempDir())
	require.ErrorIs(t, err, ErrNoGit)
}

func TestOpenIgnoresGitDir(t *testing.T) {
	gittest.Isolate(t)
	other := realDir(t)
	gittest.Run(t, other, "init", "-q")
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	t.Setenv("GIT_DIR", filepath.Join(other, ".git"))
	got, err := Open(t.Context(), dir)
	require.NoError(t, err)
	assert.Equal(t, dir, got.Root())
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestRepoOrigin(t *testing.T) {
	gittest.Isolate(t)
	type want struct {
		url   string
		error error
	}
	tests := []struct {
		name  string
		steps [][]string
		want  want
	}{
		{
			name:  "origin",
			steps: [][]string{{"remote", "add", "origin", "git@github.com:o/r.git"}},
			want:  want{url: "git@github.com:o/r.git"},
		},
		{
			name: "origin rewritten by insteadOf",
			steps: [][]string{
				{"config", "url.https://github.com/.insteadOf", "gh:"},
				{"remote", "add", "origin", "gh:o/r"},
			},
			want: want{url: "https://github.com/o/r"},
		},
		{name: "no origin", want: want{error: ErrNoOrigin}},
		{
			name:  "other remote only",
			steps: [][]string{{"remote", "add", "upstream", "https://github.com/o/r"}},
			want:  want{error: ErrNoOrigin},
		},
	}
	for _, tt := range tests { //nolint:paralleltest // t.Setenv forbids t.Parallel
		t.Run(tt.name, func(t *testing.T) {
			dir := realDir(t)
			gittest.Run(t, dir, "init", "-q")
			for _, step := range tt.steps {
				gittest.Run(t, dir, step...)
			}
			repo, err := Open(t.Context(), dir)
			require.NoError(t, err)
			got, err := repo.Origin(t.Context())
			if tt.want.error != nil {
				require.ErrorIs(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.url, got)
		})
	}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestRepoOriginFails(t *testing.T) {
	gittest.Isolate(t)
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	repo, err := Open(t.Context(), dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[broken"), 0o600))
	_, err = repo.Origin(t.Context())
	require.ErrorContains(t, err, "read the origin remote: exit status 128")
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestRepoHead(t *testing.T) {
	gittest.Isolate(t)
	tests := []struct {
		name   string
		commit bool
		detach bool
		error  error
	}{
		{name: "branch", commit: true},
		{name: "detached HEAD", commit: true, detach: true},
		{name: "no commit", error: ErrNoCommit},
	}
	for _, tt := range tests { //nolint:paralleltest // t.Setenv forbids t.Parallel
		t.Run(tt.name, func(t *testing.T) {
			dir := realDir(t)
			gittest.Run(t, dir, "init", "-q")
			var want string
			if tt.commit {
				want = commit(t, dir, map[string]string{"f": "x"})
			}
			if tt.detach {
				gittest.Run(t, dir, "checkout", "-q", "--detach")
			}
			repo, err := Open(t.Context(), dir)
			require.NoError(t, err)
			got, err := repo.Head(t.Context())
			if tt.error != nil {
				require.ErrorIs(t, err, tt.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestRepoHeadFails(t *testing.T) {
	gittest.Isolate(t)
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	repo, err := Open(t.Context(), dir)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[broken"), 0o600))
	_, err = repo.Head(t.Context())
	require.ErrorContains(t, err, "read HEAD: exit status 128")
}

func TestRedact(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in, want string
	}{
		{name: "token", in: "fatal: https://user:s3cret@host/o/r", want: "fatal: https://***@host/o/r"},      //nolint:gosec // a fake credential, which the test redacts
		{name: "two URLs", in: "https://a@h/x and ssh://b:c@h/y", want: "https://***@h/x and ssh://***@h/y"}, //nolint:gosec // a fake credential, which the test redacts
		{name: "scp remote", in: "git@github.com:o/r", want: "git@github.com:o/r"},
		{name: "no credentials", in: "https://host/o/r", want: "https://host/o/r"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, redact(tt.in))
		})
	}
}

//nolint:paralleltest // gittest.Isolate sets the git variables, which forbids t.Parallel
func TestRepoTracked(t *testing.T) {
	gittest.Isolate(t)
	dir := realDir(t)
	gittest.Run(t, dir, "init", "-q")
	commit(t, dir, map[string]string{"a/mise.local.toml": "", "b c.toml": "", "x1": ""})
	repo, err := Open(t.Context(), dir)
	require.NoError(t, err)
	type want struct {
		tracked []string
		error   assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		repo  *Repo
		paths []string
		want  want
	}{
		{name: "no path", repo: repo, want: want{error: assert.NoError}},
		{name: "tracked ones only", repo: repo, paths: []string{"a/mise.local.toml", "b c.toml", "new.toml"}, want: want{tracked: []string{"a/mise.local.toml", "b c.toml"}, error: assert.NoError}},
		{name: "a path isn't a pattern", repo: repo, paths: []string{"x*"}, want: want{tracked: []string{}, error: assert.NoError}},
		{name: "not a clone anymore", repo: &Repo{root: filepath.Join(dir, "gone")}, paths: []string{"a"}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.repo.Tracked(t.Context(), tt.paths)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.tracked, got)
		})
	}
}
