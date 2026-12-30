package analyze

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/cli/analyze/target"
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

func newClone(t *testing.T, origin string) (dir, head string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "remote", "add", "origin", origin)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600))
	gitIn(t, dir, "add", "f")
	gitIn(t, dir, "commit", "-q", "-m", "c")
	return dir, gitIn(t, dir, "rev-parse", "HEAD")
}

func blocks(names ...string) func(string) bool {
	return func(key string) bool { return slices.Contains(names, key) }
}

func TestLookup(t *testing.T) {
	sandbox(t)
	ghClone, ghHead := newClone(t, "git@github.com:o/r.git")
	corpClone, corpHead := newClone(t, "https://code.corp.io/g/p.git")
	outside, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	type want struct {
		remote remote
		error  string
	}
	tests := []struct {
		name     string
		dir      string
		args     []string
		ref      string
		provider string
		inFile   func(string) bool
		want     want
	}{
		{
			name: "github.com URL",
			args: []string{"https://github.com/o/r"},
			want: want{remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r"}}},
		},
		{
			name: "gitlab.com remote, with a ref",
			args: []string{"git@gitlab.com:g/s/p.git"},
			ref:  "v1",
			want: want{remote: remote{provider: "gitlab", target: target.Target{Host: "gitlab.com", Path: "g/s/p"}, ref: "v1"}},
		},
		{
			name: "ghe.com host",
			args: []string{"https://acme.ghe.com/o/r"},
			want: want{remote: remote{provider: "github", target: target.Target{Host: "acme.ghe.com", Path: "o/r"}}},
		},
		{
			name: "word in the host",
			args: []string{"https://gitlab.corp.io/g/p"},
			want: want{remote: remote{provider: "gitlab", target: target.Target{Host: "gitlab.corp.io", Path: "g/p"}}},
		},
		{
			name:     "--provider on an unknown host",
			args:     []string{"https://code.corp.io/o/r"},
			provider: "github",
			want:     want{remote: remote{provider: "github", target: target.Target{Host: "code.corp.io", Path: "o/r"}}},
		},
		{
			name:     "--provider over a word in the host",
			args:     []string{"https://gitlab-mirror.corp.io/o/r"},
			provider: "github",
			want:     want{remote: remote{provider: "github", target: target.Target{Host: "gitlab-mirror.corp.io", Path: "o/r"}}},
		},
		{
			name:     "--provider against the host",
			args:     []string{"https://gitlab.com/g/p"},
			provider: "github",
			want:     want{error: "gitlab.com is a GitLab host: drop --provider github"},
		},
		{
			name:   "configuration file with a gitlab block only",
			args:   []string{"https://code.corp.io/g/p"},
			inFile: blocks("gitlab", "mise"),
			want:   want{remote: remote{provider: "gitlab", target: target.Target{Host: "code.corp.io", Path: "g/p"}}},
		},
		{
			name:   "configuration file with both blocks",
			args:   []string{"https://code.corp.io/g/p"},
			inFile: blocks("github", "gitlab"),
			want:   want{error: "can't tell whether code.corp.io is GitHub or GitLab: give --provider github or --provider gitlab"},
		},
		{
			name:     "path with --provider",
			args:     []string{"g/s/p"},
			provider: "gitlab",
			want:     want{remote: remote{provider: "gitlab", target: target.Target{Host: "gitlab.com", Path: "g/s/p"}}},
		},
		{
			name:   "path with a github block",
			args:   []string{"o/r"},
			inFile: blocks("github"),
			want:   want{remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r"}}},
		},
		{
			name: "path alone",
			args: []string{"o/r"},
			want: want{error: "o/r names no host: give --provider github or --provider gitlab"},
		},
		{
			name: "bad target",
			args: []string{"x"},
			want: want{error: `a target is owner/repo, a URL or a git remote (got "x")`},
		},
		{
			name:     "bad path with --provider",
			args:     []string{"github.com/o/r"},
			provider: "github",
			want:     want{error: `a target names its host with a URL: write "https://github.com/o/r"`},
		},
		{
			name:     "unknown --provider",
			args:     []string{"o/r"},
			provider: "bitbucket",
			want:     want{error: `--provider is github or gitlab (got "bitbucket")`},
		},
		{
			name: "no target: origin at HEAD",
			dir:  ghClone,
			want: want{remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r"}, ref: ghHead}},
		},
		{
			name: "no target: --ref over HEAD",
			dir:  ghClone,
			ref:  "main",
			want: want{remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r"}, ref: "main"}},
		},
		{
			name:     "no target on an unknown host, with --provider",
			dir:      corpClone,
			provider: "gitlab",
			want:     want{remote: remote{provider: "gitlab", target: target.Target{Host: "code.corp.io", Path: "g/p"}, ref: corpHead}},
		},
		{
			name: "no target outside a clone",
			dir:  outside,
			want: want{error: "no target given, and " + outside + " isn't a git clone: give a target, such as owner/repo"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.dir != "" {
				t.Chdir(tt.dir)
				t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(tt.dir))
			}
			inFile := tt.inFile
			if inFile == nil {
				inFile = blocks()
			}
			got, err := lookup(t.Context(), tt.args, tt.ref, tt.provider, inFile)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.remote, got)
		})
	}
}

func TestRemoteOpen(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		remote remote
		want   string
		error  string
	}{
		{name: "GitHub", remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r"}}, want: "github"},
		{name: "GitLab", remote: remote{provider: "gitlab", target: target.Target{Host: "gitlab.com", Path: "g/p"}}, want: "gitlab"},
		{
			name:   "bad GitHub path",
			remote: remote{provider: "github", target: target.Target{Host: "github.com", Path: "o/r/x"}},
			error:  `a GitHub target is owner/repo (got "o/r/x" on github.com)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := tt.remote.open(zerolog.Nop())
			if tt.error != "" {
				require.EqualError(t, err, tt.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, p.Name())
		})
	}
}

func TestOfflineRoot(t *testing.T) {
	sandbox(t)
	clone, _ := newClone(t, "https://code.corp.io/g/p.git")
	sub := filepath.Join(clone, "a", "b")
	require.NoError(t, os.MkdirAll(sub, 0o750))
	outside, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	tests := []struct {
		name, dir, want string
		noGit           bool
	}{
		{name: "root of the clone", dir: sub, want: clone},
		{name: "outside a clone", dir: outside, want: outside},
		{name: "without git", dir: sub, want: sub, noGit: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(tt.dir)
			t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(outside))
			if tt.noGit {
				t.Setenv("PATH", "")
			}
			got, err := offlineRoot(t.Context())
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestOfflineUsage(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		args     []string
		ref      string
		provider string
		want     string
	}{
		{name: "nothing"},
		{name: "a target", args: []string{"o/r"}, want: "--offline reads the files of the working directory, with no provider: drop a target"},
		{name: "two", ref: "main", provider: "github", want: "--offline reads the files of the working directory, with no provider: drop --ref and --provider"},
		{
			name: "three", args: []string{"o/r"}, ref: "main", provider: "github",
			want: "--offline reads the files of the working directory, with no provider: drop a target, --ref and --provider",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := offlineUsage(tt.args, tt.ref, tt.provider)
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.want)
		})
	}
}

func TestRemoteString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, ref, want string
	}{
		{name: "the default branch", want: "o/r"},
		{name: "a branch", ref: "main", want: "o/r @ main"},
		{name: "a commit", ref: strings.Repeat("a", 40), want: "o/r @ aaaaaaa"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := remote{target: target.Target{Path: "o/r"}, ref: tt.ref}
			assert.Equal(t, tt.want, r.String())
		})
	}
}
