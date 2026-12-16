package git

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sha    = "0123456789abcdef0123456789abcdef01234567"
	sha2   = "89abcdef0123456789abcdef0123456789abcdef"
	sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	origin = "[remote \"origin\"]\n\turl = https://github.com/o/r\n"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if dir, ok := strings.CutSuffix(name, "/"); ok {
			require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), 0o750))
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
}

func clone(files map[string]string) map[string]string {
	all := map[string]string{".git/HEAD": "ref: refs/heads/main\n", ".git/config": origin}
	maps.Copy(all, files)
	return all
}

func TestOpen(t *testing.T) {
	t.Parallel()
	type want struct {
		root, gitDir, commonDir string
		error                   error
		broken                  string
	}
	tests := []struct {
		name  string
		files map[string]string
		dir   string
		want  want
	}{
		{name: "clone", files: clone(nil), want: want{root: ".", gitDir: ".git", commonDir: ".git"}},
		{name: "subdirectory of a clone", files: clone(map[string]string{"a/b/": ""}), dir: "a/b", want: want{root: ".", gitDir: ".git", commonDir: ".git"}},
		{
			name:  "worktree with a relative gitdir",
			files: map[string]string{"main/.git/worktrees/wt/commondir": "../..\n", "wt/.git": "gitdir: ../main/.git/worktrees/wt\n"},
			dir:   "wt",
			want:  want{root: "wt", gitDir: "main/.git/worktrees/wt", commonDir: "main/.git"},
		},
		{name: "not a clone", files: map[string]string{"a/": ""}, dir: "a", want: want{error: ErrNotClone}},
		{name: "broken .git file", files: map[string]string{".git": "nonsense\n"}, want: want{broken: `doesn't start with "gitdir:"`}},
		{name: "gitdir that doesn't exist", files: map[string]string{".git": "gitdir: missing\n"}, want: want{broken: "the git dir named in"}},
		{name: "gitdir that is a file", files: map[string]string{".git": "gitdir: f\n", "f": "x"}, want: want{broken: "isn't a directory"}},
		{name: "unreadable commondir", files: map[string]string{".git/commondir/": ""}, want: want{broken: "open the clone"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, tt.files)
			got, err := Open(filepath.Join(root, tt.dir))
			switch {
			case tt.want.broken != "":
				require.ErrorContains(t, err, tt.want.broken)
				require.NotErrorIs(t, err, ErrNotClone)
			case tt.want.error != nil:
				require.ErrorIs(t, err, tt.want.error)
			default:
				require.NoError(t, err)
				assert.Equal(t, filepath.Join(root, tt.want.root), got.root)
				assert.Equal(t, filepath.Join(root, tt.want.gitDir), got.gitDir)
				assert.Equal(t, filepath.Join(root, tt.want.commonDir), got.commonDir)
			}
		})
	}
}

func TestRepoRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFiles(t, root, clone(map[string]string{"a/": ""}))
	repo, err := Open(filepath.Join(root, "a"))
	require.NoError(t, err)
	assert.Equal(t, root, repo.Root())
}

func TestRepoOrigin(t *testing.T) {
	t.Parallel()
	type want struct {
		origin string
		error  error
		broken bool
	}
	tests := []struct {
		name  string
		files map[string]string
		dir   string
		want  want
	}{
		{name: "url", files: clone(nil), want: want{origin: "https://github.com/o/r"}},
		{
			name:  "scp-like among other keys",
			files: clone(map[string]string{".git/config": "[core]\n\tbare = false\n[remote \"origin\"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\turl = git@github.com:o/r.git\n"}),
			want:  want{origin: "git@github.com:o/r.git"},
		},
		{
			name:  "quoted with a trailing comment",
			files: clone(map[string]string{".git/config": "[remote \"origin\"]\n\turl = \"https://gitlab.com/g/p\" ; set by hand\n"}),
			want:  want{origin: "https://gitlab.com/g/p"},
		},
		{
			name:  "quoted with an escape and spaces",
			files: clone(map[string]string{".git/config": "[remote \"origin\"]\n\turl = \"https://h.example.com/a b\\\"c\"  # x\n"}),
			want:  want{origin: "https://h.example.com/a b\"c"},
		},
		{
			name:  "upper-case section and key",
			files: clone(map[string]string{".git/config": "[Remote \"origin\"]\n\tURL=https://github.com/o/r\n"}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name:  "comment lines skipped",
			files: clone(map[string]string{".git/config": "[remote \"origin\"]\n# url = https://wrong.example.com/o/r\n; url = x\n\turl = https://github.com/o/r\n"}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name:  "other remote first",
			files: clone(map[string]string{".git/config": "[remote \"upstream\"]\n\turl = https://github.com/u/r\n[remote \"origin\"]\n\turl = https://github.com/o/r\n"}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name:  "key on the header line",
			files: clone(map[string]string{".git/config": "[remote \"origin\"] url = https://github.com/o/r\n"}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name:  "legacy dotted section",
			files: clone(map[string]string{".git/config": "[remote.Origin]\n\turl = https://github.com/o/r\n"}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name:  "extensions",
			files: clone(map[string]string{".git/config": "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tpartialclone = origin\n\tworktreeConfig = true\n" + origin}),
			want:  want{origin: "https://github.com/o/r"},
		},
		{
			name: "worktree reads the common config",
			files: map[string]string{
				"main/.git/config": origin, "main/.git/worktrees/wt/commondir": "../..\n", "main/.git/worktrees/wt/HEAD": "ref: refs/heads/main\n",
				"wt/.git": "gitdir: ../main/.git/worktrees/wt\n",
			},
			dir:  "wt",
			want: want{origin: "https://github.com/o/r"},
		},
		{
			name:  "no origin",
			files: clone(map[string]string{".git/config": "[remote \"upstream\"]\n\turl = https://github.com/u/r\n"}),
			want:  want{error: ErrNoOrigin},
		},
		{name: "subsection names are case-sensitive", files: clone(map[string]string{".git/config": "[remote \"Origin\"]\n\turl = x\n"}), want: want{error: ErrNoOrigin}},
		{name: "empty url", files: clone(map[string]string{".git/config": "[remote \"origin\"]\n\turl =\n"}), want: want{error: ErrNoOrigin}},
		{name: "unterminated header", files: clone(map[string]string{".git/config": "[remote \"origin\"\n\turl = x\n"}), want: want{error: ErrNoOrigin}},
		{name: "section without a subsection", files: clone(map[string]string{".git/config": "[remote]\n\turl = x\n"}), want: want{error: ErrNoOrigin}},
		{name: "no config", files: map[string]string{".git/HEAD": "ref: refs/heads/main\n"}, want: want{error: ErrNoOrigin}},
		{name: "unreadable config", files: map[string]string{".git/config/": ""}, want: want{broken: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, tt.files)
			r, err := Open(filepath.Join(root, tt.dir))
			require.NoError(t, err)
			got, err := r.Origin()
			switch {
			case tt.want.broken:
				require.ErrorContains(t, err, "read the origin remote")
			case tt.want.error != nil:
				require.ErrorIs(t, err, tt.want.error)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want.origin, got)
			}
		})
	}
}

func TestRepoHead(t *testing.T) {
	t.Parallel()
	type want struct {
		sha    string
		error  error
		broken string
	}
	tests := []struct {
		name  string
		files map[string]string
		dir   string
		want  want
	}{
		{name: "loose ref", files: clone(map[string]string{".git/refs/heads/main": sha + "\n"}), want: want{sha: sha}},
		{
			name:  "packed refs only",
			files: clone(map[string]string{".git/packed-refs": "# pack-refs with: peeled fully-peeled sorted\n" + sha2 + " refs/heads/dev\n" + sha + " refs/heads/main\n^" + sha2 + "\n\n"}),
			want:  want{sha: sha},
		},
		{
			name:  "loose ref wins over packed refs",
			files: clone(map[string]string{".git/refs/heads/main": sha2 + "\n", ".git/packed-refs": sha + " refs/heads/main\n"}),
			want:  want{sha: sha2},
		},
		{name: "detached", files: clone(map[string]string{".git/HEAD": sha + "\n"}), want: want{sha: sha}},
		{name: "detached sha-256", files: clone(map[string]string{".git/HEAD": sha256 + "\n"}), want: want{sha: sha256}},
		{name: "symbolic ref to a symbolic ref", files: clone(map[string]string{".git/refs/heads/main": "ref: refs/heads/dev\n", ".git/refs/heads/dev": sha}), want: want{sha: sha}},
		{
			name: "worktree",
			files: map[string]string{
				"main/.git/HEAD": "ref: refs/heads/main\n", "main/.git/refs/heads/main": sha + "\n", "main/.git/refs/heads/feature": sha2 + "\n",
				"main/.git/worktrees/wt/HEAD": "ref: refs/heads/feature\n", "main/.git/worktrees/wt/commondir": "../..\n",
				"wt/.git": "gitdir: ../main/.git/worktrees/wt\n",
			},
			dir:  "wt",
			want: want{sha: sha2},
		},
		{name: "subdirectory", files: clone(map[string]string{".git/refs/heads/main": sha, "a/b/": ""}), dir: "a/b", want: want{sha: sha}},
		{
			name:  "extensions",
			files: clone(map[string]string{".git/config": "[extensions]\n\tpartialclone = origin\n\tworktreeConfig = true\n", ".git/refs/heads/main": sha}),
			want:  want{sha: sha},
		},
		{name: "unborn branch", files: clone(nil), want: want{error: ErrNoCommit}},
		{name: "unborn branch with packed refs", files: clone(map[string]string{".git/packed-refs": sha + " refs/heads/dev\n"}), want: want{error: ErrNoCommit}},
		{name: "reftable", files: clone(map[string]string{".git/HEAD": "ref: refs/heads/.invalid\n"}), want: want{broken: "reftable"}},
		{name: "not a commit", files: clone(map[string]string{".git/HEAD": "nonsense\n"}), want: want{broken: "not a commit"}},
		{name: "symbolic ref loop", files: clone(map[string]string{".git/refs/heads/main": "ref: refs/heads/main\n"}), want: want{broken: "symbolic refs"}},
		{name: "ref outside the git dir", files: clone(map[string]string{".git/HEAD": "ref: ../outside\n", "outside": sha}), want: want{broken: "read HEAD"}},
		{name: "unreadable ref", files: clone(map[string]string{".git/refs/heads/main/": ""}), want: want{broken: "read HEAD"}},
		{name: "unreadable packed refs", files: clone(map[string]string{".git/packed-refs/": ""}), want: want{broken: "read HEAD"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeFiles(t, root, tt.files)
			r, err := Open(filepath.Join(root, tt.dir))
			require.NoError(t, err)
			got, err := r.Head()
			switch {
			case tt.want.broken != "":
				require.ErrorContains(t, err, tt.want.broken)
				require.NotErrorIs(t, err, ErrNoCommit)
			case tt.want.error != nil:
				require.ErrorIs(t, err, tt.want.error)
			default:
				require.NoError(t, err)
				assert.Equal(t, tt.want.sha, got)
			}
		})
	}
}
