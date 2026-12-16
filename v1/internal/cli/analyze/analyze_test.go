package analyze

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/output"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

func equalError(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, s, msgAndArgs...)
	}
}

var envVars = []string{
	"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "PLUMBER_CONFIG",
	"PLUMBER_ANALYZE_MIN_SCORE", "PLUMBER_ANALYZE_REF",
}

func setEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	for _, k := range envVars {
		t.Setenv(k, vars[k])
	}
}

func plumberFailure(t assert.TestingT, err error, msgAndArgs ...any) bool {
	return assert.Equal(t, &output.PlumberError{Code: output.Failure}, err, msgAndArgs...)
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plumber.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestNewCmd(t *testing.T) {
	v0 := writeConfig(t, "version: \"2.0\"\n")
	off := writeConfig(t, "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n")
	badScore := writeConfig(t, "version: \"3.0\"\nanalyze:\n  min_score: Z\n")
	work := t.TempDir()
	t.Chdir(work)
	require.NoError(t, os.Mkdir(filepath.Join(work, "found"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(work, "found", config.DefaultFile), []byte("version: \"2.0\"\n"), 0o600))
	type want struct {
		error assert.ErrorAssertionFunc
		logs  string
		out   string
	}
	tests := []struct {
		name string
		env  map[string]string
		cwd  string
		args []string
		want want
	}{
		{name: "no target outside a clone", args: []string{"github"}, want: want{error: errorContains("no target given, and " + work + " isn't a git clone")}},
		{name: "two targets", args: []string{"github", "o/r", "g/p"}, want: want{error: errorContains("accepts at most 1 arg(s), received 2")}},
		{name: "unknown flag", args: []string{"github", "o/r", "--bogus"}, want: want{error: errorContains("unknown flag: --bogus")}},
		{name: "--branch is gone", args: []string{"github", "o/r", "--branch", "main"}, want: want{error: errorContains("unknown flag: --branch")}},
		{
			name: "bad target",
			args: []string{"github", "notaurl::x"},
			want: want{error: errorContains(`a target is owner/repo, a URL or a git remote (got "notaurl::x")`)},
		},
		{
			name: "unknown control",
			args: []string{"github", "o/r", "--controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "unknown control to skip",
			args: []string{"gitlab", "g/p", "--skip-controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "--controls with --skip-controls",
			args: []string{"github", "o/r", "--controls", "container", "--skip-controls", "container"},
			want: want{error: equalError("--controls and --skip-controls can't be used together")},
		},
		{
			name: "v0 configuration",
			args: []string{"github", "o/r", "-c", v0},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "control turned off in the configuration",
			args: []string{"github", "o/r", "--config", off, "--controls", "container"},
			want: want{error: errorContains("controls turned off in the configuration: container")},
		},
		{
			name: "missing configuration named with -c",
			args: []string{"github", "o/r", "-c", "missing.yaml"},
			want: want{error: errorContains("missing.yaml")},
		},
		{
			name: "PLUMBER_CONFIG is ignored",
			env:  map[string]string{"PLUMBER_CONFIG": v0},
			args: []string{"github", "o/r"},
			want: want{error: plumberFailure, logs: "GitHub needs a token"},
		},
		{name: "--no-config is gone", args: []string{"github", "o/r", "--no-config"}, want: want{error: errorContains("unknown flag: --no-config")}},
		{
			name: "configuration found in the working directory",
			cwd:  "found",
			args: []string{"github", "o/r"},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "bad --min-score names the flag",
			args: []string{"github", "o/r", "--min-score", "Z"},
			want: want{error: equalError(`--min-score: "Z" is not a number from 0 to 100`)},
		},
		{
			name: "PLUMBER_ANALYZE_MIN_SCORE is ignored",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"github", "o/r"},
			want: want{error: plumberFailure, logs: "GitHub needs a token"},
		},
		{
			name: "bad min_score in the file names the file",
			args: []string{"github", "o/r", "-c", badScore},
			want: want{error: errorContains("read " + badScore + ": decode the configuration:")},
		},
		{
			name: "--min-score replaces min_score from the file",
			args: []string{"github", "o/r", "-c", badScore, "--min-score", "80"},
			want: want{error: plumberFailure, logs: "GitHub needs a token"},
		},
		{
			name: "points gate",
			args: []string{"github", "o/r", "--min-score", "80"},
			want: want{error: plumberFailure, logs: "GitHub needs a token"},
		},
		{name: "--provider is gone", args: []string{"github", "o/r", "--provider", "github"}, want: want{error: errorContains("unknown flag: --provider")}},
		{name: "--resolve-depth is gone", args: []string{"github", "o/r", "--resolve-depth", "1"}, want: want{error: errorContains("unknown flag: --resolve-depth")}},
		{
			name: "host that names the other provider",
			args: []string{"gitlab", "https://github.com/o/r"},
			want: want{error: equalError("github.com is a GitHub host: run plumber analyze github")},
		},
		{
			name: "host without a scheme",
			args: []string{"github", "github.com/o/r"},
			want: want{error: equalError(`a target names its host with a URL: write "https://github.com/o/r"`)},
		},
		{
			name: "self-managed GitLab",
			args: []string{"gitlab", "https://gitlab.corp.io/g/p"},
			want: want{error: plumberFailure, logs: "GitLab needs a token"},
		},
		{name: "no subcommand", args: []string{}, want: want{error: assert.NoError, out: "Available Commands:"}},
		{
			name: "target without a subcommand",
			args: []string{"github.com/o/r"},
			want: want{error: equalError(`unknown command "github.com/o/r": run plumber analyze github <target> or plumber analyze gitlab <target>`)},
		},
		{name: "github no token", args: []string{"github", "o/r"}, want: want{error: plumberFailure, logs: "GitHub needs a token"}},
		{name: "gitlab no token", args: []string{"gitlab", "g/p"}, want: want{error: plumberFailure, logs: "GitLab needs a token"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			t.Chdir(filepath.Join(work, tt.cwd))
			var out, logs bytes.Buffer
			logger := zerolog.New(&logs)
			cmd := NewCmd(&logger)
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(tt.args)
			tt.want.error(t, cmd.Execute())
			assert.Contains(t, out.String(), tt.want.out)
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}
