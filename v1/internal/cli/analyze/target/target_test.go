package target

import (
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const secret = "SECRET"

func TestParse(t *testing.T) {
	t.Parallel()

	type want struct {
		target Target
		err    string
	}
	shape := func(s string) string {
		return `a target is owner/repo, a URL or a git remote (got "` + s + `")`
	}
	url := func(s string) string {
		return `a target names its host with a URL: write "https://` + s + `"`
	}
	tests := []struct {
		name        string
		input       string
		defaultHost string
		want        want
	}{
		{name: "bare", input: "github.com/o/r", want: want{err: shape("github.com/o/r")}},
		{name: "url with www, upper case, .git and slash", input: "https://www.GitHub.com/o/r.git/", want: want{target: Target{"github.com", "o/r"}}},
		{name: "http", input: "http://github.com/o/r", want: want{target: Target{"github.com", "o/r"}}},
		{name: "subgroups", input: "gitlab.example.com/g/sub/p", want: want{err: shape("gitlab.example.com/g/sub/p")}},
		{name: "relative path", input: "../a/b", want: want{err: shape("../a/b")}},
		{name: "scp-like", input: "git@gitlab.example.com:g/p.git", want: want{target: Target{"gitlab.example.com", "g/p"}}},
		{name: "ssh", input: "ssh://git@github.com/o/r.git", want: want{target: Target{"github.com", "o/r"}}},
		{name: "ssh with a port", input: "ssh://git@gitlab.corp.io:2222/g/p", want: want{target: Target{"gitlab.corp.io", "g/p"}}},
		{name: "ssh with the default port", input: "ssh://git@github.com:22/o/r", want: want{target: Target{"github.com", "o/r"}}},
		{name: "https with a port", input: "https://gitlab.corp.io:8443/g/p", want: want{target: Target{"gitlab.corp.io:8443", "g/p"}}},
		{name: "browser url with a trailing path", input: "https://github.com/o/r/tree/main", want: want{target: Target{"github.com", "o/r/tree/main"}}},
		{name: "browser url with a query and a fragment", input: "https://gitlab.com/g/p?tab=readme#top", want: want{target: Target{"gitlab.com", "g/p"}}},
		{name: "fragment alone", input: "https://github.com/o/r#readme", want: want{target: Target{"github.com", "o/r"}}},
		{name: "user without a colon", input: "user@github.com/o/r", want: want{err: shape("github.com/o/r")}},
		{name: "scp-like with an all-digit owner", input: "git@github.com:1234/repo.git", want: want{target: Target{"github.com", "1234/repo"}}},
		{name: "scp-like with an all-digit group and subgroups", input: "git@gitlab.example.com:42/sub/p.git", want: want{target: Target{"gitlab.example.com", "42/sub/p"}}},
		{name: "scp-like without a user", input: "github.com:o/r.git", want: want{target: Target{"github.com", "o/r"}}},
		{name: "scp-like without a user, subgroups", input: "gitlab.example.com:g/sub/p.git", want: want{target: Target{"gitlab.example.com", "g/sub/p"}}},
		{name: "port without a scheme", input: "gitlab.corp.io:8443/g/p", want: want{err: shape("gitlab.corp.io:8443/g/p")}},
		{name: "single-label host with a scheme", input: "https://gitlab:8443/g/p", want: want{target: Target{"gitlab:8443", "g/p"}}},
		{name: "default https port", input: "https://github.com:443/o/r", want: want{target: Target{"github.com", "o/r"}}},
		{name: "default http port", input: "http://gitlab.corp.io:80/g/p", want: want{target: Target{"gitlab.corp.io", "g/p"}}},
		{name: "http port on https", input: "https://gitlab.corp.io:80/g/p", want: want{target: Target{"gitlab.corp.io:80", "g/p"}}},
		{name: "credentials", input: "https://gitlab-ci-token:" + secret + "@gitlab/g/p.git", want: want{target: Target{"gitlab", "g/p"}}},
		{name: "credentials in a bad target", input: "https://gitlab-ci-token:" + secret + "@gitlab", want: want{err: shape("https://gitlab")}},
		{name: "credentials with a bad scheme", input: "ftp://u:" + secret + "@host/o/r", want: want{err: `a target's scheme is https://, http:// or ssh:// (got "ftp://host/o/r")`}},
		{name: "single-label host without a scheme", input: "gitlab/g/p", want: want{err: shape("gitlab/g/p")}},
		{name: "scheme not supported", input: "ftp://github.com/o/r", want: want{err: `a target's scheme is https://, http:// or ssh:// (got "ftp://github.com/o/r")`}},
		{name: "not a url", input: "notaurl::x", want: want{err: shape("notaurl::x")}},
		{name: "no host", input: "o/r", want: want{err: shape("o/r")}},
		{name: "empty path", input: "github.com/", want: want{err: shape("github.com/")}},
		{name: "empty segment", input: "gitlab.com//p", want: want{err: shape("gitlab.com//p")}},
		{name: "host alone", input: "gitlab.com", want: want{err: shape("gitlab.com")}},
		{name: "empty", input: "", want: want{err: shape("")}},
		{name: "owner and repo", input: "o/r", defaultHost: "github.com", want: want{target: Target{"github.com", "o/r"}}},
		{name: "group path", input: "g/sub/p.git/", defaultHost: "gitlab.com", want: want{target: Target{"gitlab.com", "g/sub/p"}}},
		{name: "group with a dot", input: "my.team/p", defaultHost: "gitlab.com", want: want{target: Target{"gitlab.com", "my.team/p"}}},
		{name: "url on another host", input: "https://gitlab.corp.io/g/p", defaultHost: "gitlab.com", want: want{target: Target{"gitlab.corp.io", "g/p"}}},
		{name: "remote on another host", input: "git@ghes.corp.io:o/r.git", defaultHost: "github.com", want: want{target: Target{"ghes.corp.io", "o/r"}}},
		{name: "host without a scheme", input: "github.com/o/r", defaultHost: "github.com", want: want{err: url("github.com/o/r")}},
		{name: "www host without a scheme", input: "www.gitlab.com/g/p", defaultHost: "gitlab.com", want: want{err: url("www.gitlab.com/g/p")}},
		{name: "ghe.com host without a scheme", input: "acme.ghe.com/o/r", defaultHost: "github.com", want: want{err: url("acme.ghe.com/o/r")}},
		{name: "port without a scheme on a path", input: "gitlab.corp.io:8443/g/p", defaultHost: "gitlab.com", want: want{err: url("gitlab.corp.io:8443/g/p")}},
		{name: "user without a colon on a path", input: "user:" + secret + "@github.com/o/r", defaultHost: "github.com", want: want{err: url("github.com/o/r")}},
		{name: "empty segment on a path", input: "o//r", defaultHost: "github.com", want: want{err: shape("o//r")}},
		{name: "one segment", input: "o", defaultHost: "github.com", want: want{err: shape("o")}},
		{name: "empty path", input: "", defaultHost: "github.com", want: want{err: shape("")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse(tt.input, tt.defaultHost)
			if tt.want.err != "" {
				require.EqualError(t, err, tt.want.err)
				assert.NotContains(t, err.Error(), secret)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.target, got)
		})
	}
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git isn't on PATH")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

//nolint:paralleltest // requireGit sets the git variables, which forbids t.Parallel
func TestOrigin(t *testing.T) {
	requireGit(t)

	type want struct {
		target Target
		commit bool
		err    func(dir string) string
	}
	tests := []struct {
		name   string
		steps  [][]string
		commit bool
		want   want
	}{
		{
			name:   "clone with origin",
			steps:  [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@gitlab.example.com:g/p.git"}},
			commit: true,
			want:   want{target: Target{"gitlab.example.com", "g/p"}, commit: true},
		},
		{
			name: "partial clone",
			steps: [][]string{
				{"init", "-q"}, {"remote", "add", "origin", "https://github.com/o/r"},
				{"config", "core.repositoryformatversion", "1"}, {"config", "extensions.partialclone", "origin"},
			},
			commit: true,
			want:   want{target: Target{"github.com", "o/r"}, commit: true},
		},
		{
			name: "sparse checkout with a worktree config",
			steps: [][]string{
				{"init", "-q"}, {"remote", "add", "origin", "https://github.com/o/r"},
				{"config", "core.repositoryformatversion", "1"}, {"config", "extensions.worktreeConfig", "true"},
			},
			commit: true,
			want:   want{target: Target{"github.com", "o/r"}, commit: true},
		},
		{
			name: "not a clone",
			want: want{err: func(dir string) string {
				return "no target given, and " + dir + " isn't a git clone: give a target, such as owner/repo"
			}},
		},
		{
			name:  "no origin",
			steps: [][]string{{"init", "-q"}},
			want: want{err: func(dir string) string {
				return "no target given, and the clone at " + dir + " has no origin remote: give a target"
			}},
		},
		{
			name:  "origin that isn't a target",
			steps: [][]string{{"init", "-q"}, {"remote", "add", "origin", "/srv/git/repo"}},
			want: want{err: func(dir string) string {
				return "the origin remote of " + dir + ` isn't a target: a target is owner/repo, a URL or a git remote (got "/srv/git/repo")`
			}},
		},
		{
			name:  "origin with credentials that isn't a target",
			steps: [][]string{{"init", "-q"}, {"remote", "add", "origin", "https://u:" + secret + "@host.example.com"}},
			want: want{err: func(dir string) string {
				return "the origin remote of " + dir + ` isn't a target: a target is owner/repo, a URL or a git remote (got "https://host.example.com")`
			}},
		},
		{
			name:  "no commit",
			steps: [][]string{{"init", "-q"}, {"remote", "add", "origin", "https://github.com/o/r"}},
			want: want{err: func(dir string) string {
				return "no target given, and the clone at " + dir + " has no commit: give a target"
			}},
		},
	}
	for _, tt := range tests { //nolint:paralleltest // t.Setenv forbids t.Parallel
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, step := range tt.steps {
				runGit(t, dir, step...)
			}
			if tt.commit {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600))
				runGit(t, dir, "add", "f")
				runGit(t, dir, "commit", "-q", "-m", "c")
			}
			got, sha, err := Origin(dir)
			if tt.want.err != nil {
				require.EqualError(t, err, tt.want.err(dir))
				assert.NotContains(t, err.Error(), secret)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.target, got)
			if tt.want.commit {
				assert.Equal(t, runGit(t, dir, "rev-parse", "HEAD"), sha)
			}
		})
	}
}

//nolint:paralleltest // requireGit sets the git variables, which forbids t.Parallel
func TestLocal(t *testing.T) {
	requireGit(t)

	type want struct {
		target Target
		err    func(dir string) string
	}
	tests := []struct {
		name   string
		steps  [][]string
		subdir string
		want   want
	}{
		{
			name:  "clone with no commit",
			steps: [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:o/r.git"}},
			want:  want{target: Target{"github.com", "o/r"}},
		},
		{
			name:   "subdirectory of a clone",
			steps:  [][]string{{"init", "-q"}, {"remote", "add", "origin", "https://ghes.corp.io/o/r"}},
			subdir: "a/b",
			want:   want{target: Target{"ghes.corp.io", "o/r"}},
		},
		{
			name: "not a clone",
			want: want{err: func(dir string) string {
				return "--static reads the git clone in the working directory, and " + dir + " isn't one: run it inside a clone"
			}},
		},
		{
			name:  "no origin",
			steps: [][]string{{"init", "-q"}},
			want: want{err: func(dir string) string {
				return "--static reads the origin remote to check its host, and the clone at " + dir +
					" has none: add it with git remote add origin <url>"
			}},
		},
		{
			name:  "origin that isn't a target",
			steps: [][]string{{"init", "-q"}, {"remote", "add", "origin", "/srv/git/repo"}},
			want: want{err: func(dir string) string {
				return "the origin remote of " + dir + ` isn't a target: a target is owner/repo, a URL or a git remote (got "/srv/git/repo")`
			}},
		},
	}
	for _, tt := range tests { //nolint:paralleltest // t.Setenv forbids t.Parallel
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, step := range tt.steps {
				runGit(t, root, step...)
			}
			dir := filepath.Join(root, filepath.FromSlash(tt.subdir))
			require.NoError(t, os.MkdirAll(dir, 0o750))
			got, gotRoot, err := Local(dir)
			if tt.want.err != nil {
				require.EqualError(t, err, tt.want.err(dir))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.target, got)
			assert.Equal(t, root, gotRoot)
		})
	}
}

func newClone(t *testing.T, origin string) (dir, head string) {
	t.Helper()
	requireGit(t)
	dir = t.TempDir()
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "remote", "add", "origin", origin)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600))
	runGit(t, dir, "add", "f")
	runGit(t, dir, "commit", "-q", "-m", "c")
	return dir, runGit(t, dir, "rev-parse", "HEAD")
}

func equalError(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, s, msgAndArgs...)
	}
}

func TestResolve(t *testing.T) {
	work := t.TempDir()
	clone, head := newClone(t, "https://gitlab.example.com/g/s/p.git")
	type want struct {
		error  assert.ErrorAssertionFunc
		target Target
		ref    string
	}
	tests := []struct {
		name string
		dir  string
		args []string
		ref  string
		want want
	}{
		{
			name: "target and ref",
			args: []string{"o/r"},
			ref:  "main",
			want: want{error: assert.NoError, target: Target{Host: "github.com", Path: "o/r"}, ref: "main"},
		},
		{
			name: "target, no ref",
			args: []string{"https://gitlab.com/g/p"},
			want: want{error: assert.NoError, target: Target{Host: "gitlab.com", Path: "g/p"}},
		},
		{name: "bad target", args: []string{"x"}, want: want{error: equalError(`a target is owner/repo, a URL or a git remote (got "x")`)}},
		{name: "no target outside a clone", want: want{error: equalError("no target given, and " + work + " isn't a git clone: give a target, such as owner/repo")}},
		{
			name: "no target in a clone",
			dir:  clone,
			want: want{error: assert.NoError, target: Target{Host: "gitlab.example.com", Path: "g/s/p"}, ref: head},
		},
		{
			name: "no target in a clone, with a ref",
			dir:  clone,
			ref:  "v1.0",
			want: want{error: assert.NoError, target: Target{Host: "gitlab.example.com", Path: "g/s/p"}, ref: "v1.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(cmp.Or(tt.dir, work))
			got, ref, err := Resolve(tt.args, tt.ref, "github.com")
			tt.want.error(t, err)
			assert.Equal(t, tt.want.target, got)
			assert.Equal(t, tt.want.ref, ref)
		})
	}
}
