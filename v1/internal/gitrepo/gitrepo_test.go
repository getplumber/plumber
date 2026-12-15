package gitrepo

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func initRepo(t *testing.T, dir, origin string, commit bool) string {
	t.Helper()
	r, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	if origin != "" {
		_, err = r.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{origin}})
		require.NoError(t, err)
	}
	if !commit {
		return ""
	}
	wt, err := r.Worktree()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600))
	_, err = wt.Add("f")
	require.NoError(t, err)
	sig := &object.Signature{Name: "t", Email: "t@example.com", When: time.Unix(0, 0)}
	h, err := wt.Commit("c", &git.CommitOptions{Author: sig, Committer: sig})
	require.NoError(t, err)
	return h.String()
}

func linkWorktree(t *testing.T, main, dir string) {
	t.Helper()
	admin := filepath.Join(main, ".git", "worktrees", "wt")
	require.NoError(t, os.MkdirAll(admin, 0o750))
	head, err := os.ReadFile(filepath.Join(main, ".git", "HEAD"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(admin, "HEAD"), head, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(admin, "commondir"), []byte("../..\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(admin, "gitdir"), []byte(filepath.Join(dir, ".git")+"\n"), 0o600))
	require.NoError(t, os.MkdirAll(dir, 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".git"), []byte("gitdir: "+admin+"\n"), 0o600))
}

func TestOpen(t *testing.T) {
	t.Parallel()
	type want struct {
		error  error
		broken bool
	}
	tests := []struct {
		name  string
		setup func(t *testing.T) string
		want  want
	}{
		{
			name: "clone",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				initRepo(t, dir, "", false)
				return dir
			},
		},
		{
			name: "subdirectory of a clone",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				initRepo(t, dir, "", false)
				sub := filepath.Join(dir, "a", "b")
				require.NoError(t, os.MkdirAll(sub, 0o750))
				return sub
			},
		},
		{
			name: "not a clone",
			setup: func(t *testing.T) string {
				t.Helper()
				return t.TempDir()
			},
			want: want{error: ErrNotClone},
		},
		{
			name: "broken .git file",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".git"), []byte("nonsense\n"), 0o600))
				return dir
			},
			want: want{broken: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Open(tt.setup(t))
			switch {
			case tt.want.broken:
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrNotClone)
			case tt.want.error != nil:
				require.ErrorIs(t, err, tt.want.error)
			default:
				require.NoError(t, err)
				assert.NotNil(t, got)
			}
		})
	}
}

func TestRepoOrigin(t *testing.T) {
	t.Parallel()
	type want struct {
		origin string
		error  error
	}
	tests := []struct {
		name   string
		origin string
		want   want
	}{
		{name: "scp-like", origin: "git@github.com:o/r.git", want: want{origin: "git@github.com:o/r.git"}},
		{name: "url", origin: "https://gitlab.com/g/p", want: want{origin: "https://gitlab.com/g/p"}},
		{name: "no origin", want: want{error: ErrNoOrigin}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			initRepo(t, dir, tt.origin, false)
			r, err := Open(dir)
			require.NoError(t, err)
			got, err := r.Origin()
			if tt.want.error != nil {
				require.ErrorIs(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.origin, got)
		})
	}
}

func TestRepoHead(t *testing.T) {
	t.Parallel()
	type want struct {
		error error
	}
	tests := []struct {
		name     string
		commit   bool
		worktree bool
		want     want
	}{
		{name: "commit", commit: true},
		{name: "linked worktree", commit: true, worktree: true},
		{name: "no commit", want: want{error: ErrNoCommit}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			sha := initRepo(t, dir, "https://github.com/o/r", tt.commit)
			if tt.worktree {
				wt := filepath.Join(t.TempDir(), "wt")
				linkWorktree(t, dir, wt)
				dir = wt
			}
			r, err := Open(dir)
			require.NoError(t, err)
			got, err := r.Head()
			if tt.want.error != nil {
				require.ErrorIs(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, sha, got)
			if tt.worktree {
				origin, err := r.Origin()
				require.NoError(t, err)
				assert.Equal(t, "https://github.com/o/r", origin)
			}
		})
	}
}
