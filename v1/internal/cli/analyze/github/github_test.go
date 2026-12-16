package github

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/cli/analyze/target"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	githubprovider "github.com/getplumber/plumber/v1/internal/provider/github"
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

func plumberError(code int) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.Equal(t, &output.PlumberError{Code: code}, err, msgAndArgs...)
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

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func newClone(t *testing.T, origin string) (dir, head string) {
	t.Helper()
	requireGit(t)
	dir = t.TempDir()
	git(t, dir, "init", "-q")
	git(t, dir, "remote", "add", "origin", origin)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600))
	git(t, dir, "add", "f")
	git(t, dir, "commit", "-q", "-m", "c")
	return dir, git(t, dir, "rev-parse", "HEAD")
}

func wantStaticAnalyzer(cfg *config.Config, root string, only, skip []string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := githubprovider.NewStaticAnalyzer(zerolog.Nop(), cfg.Github, root, only, skip)
		require.NoError(t, err)
		return a
	}
}

func wantAnalyzer(cfg *config.Config, host, path, ref string, only, skip []string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := githubprovider.NewAnalyzer(zerolog.Nop(), cfg.Github, host, path, ref, only, skip)
		require.NoError(t, err)
		return a
	}
}

func TestNewAnalyzeCommand(t *testing.T) {
	t.Parallel()
	type want struct {
		use   string
		flags []string
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "use and flags",
			want: want{
				use:   "github [target]",
				flags: []string{"ref", "static", "config", "controls", "skip-controls", "min-score", "output"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := newAnalyzeCommand(new(zerolog.Nop())).cmd
			assert.Equal(t, tt.want.use, cmd.Use)
			var flags []string
			cmd.Flags().VisitAll(func(f *pflag.Flag) { flags = append(flags, f.Name) })
			assert.Equal(t, tt.want.flags, flags)
		})
	}
}

func TestAnalyzeCommandPreRunE(t *testing.T) {
	work := t.TempDir()
	clone, head := newClone(t, "git@github.com:o/r.git")
	gitlabClone, _ := newClone(t, "https://gitlab.com/g/p")
	def := config.Default()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer func(t *testing.T) Analyzer
	}
	tests := []struct {
		name string
		env  map[string]string
		dir  string
		args []string
		want want
	}{
		{name: "github.com, default branch", args: []string{"o/r"}, want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "", nil, nil)}},
		{
			name: "PLUMBER_ANALYZE_REF is ignored",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"o/r"},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "", nil, nil)},
		},
		{name: "--ref", args: []string{"o/r", "--ref", "main"}, want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "main", nil, nil)}},
		{name: "an empty --ref is unset", args: []string{"o/r", "--ref="}, want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "", nil, nil)}},
		{
			name: "--controls",
			args: []string{"o/r", "--controls", "container"},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "", []string{"container"}, nil)},
		},
		{
			name: "--skip-controls",
			args: []string{"owner/repo", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "owner/repo", "", nil, []string{"container"})},
		},
		{
			name: "--controls with --skip-controls",
			args: []string{"o/r", "--controls", "container", "--skip-controls", "container"},
			want: want{error: equalError("--controls and --skip-controls can't be used together")},
		},
		{
			name: "GitHub Enterprise Server",
			args: []string{"https://github.corp.io/o/r"},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.corp.io", "o/r", "", nil, nil)},
		},
		{name: "no target: origin at HEAD", dir: clone, args: []string{}, want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", head, nil, nil)}},
		{
			name: "no target: --ref over HEAD",
			dir:  clone,
			args: []string{"--ref", "v2"},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", "v2", nil, nil)},
		},
		{
			name: "no target: PLUMBER_ANALYZE_REF is ignored",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			dir:  clone,
			args: []string{},
			want: want{error: assert.NoError, analyzer: wantAnalyzer(def, "github.com", "o/r", head, nil, nil)},
		},
		{
			name: "gitlab.com is the other provider",
			args: []string{"https://gitlab.com/g/p"},
			want: want{error: equalError("gitlab.com is a GitLab host: run plumber analyze gitlab")},
		},
		{
			name: "bad target",
			args: []string{"notaurl::x"},
			want: want{error: equalError(`a target is owner/repo, a URL or a git remote (got "notaurl::x")`)},
		},
		{
			name: "bad --min-score",
			args: []string{"o/r", "--min-score", "Z"},
			want: want{error: equalError(`--min-score: "Z" is not a number from 0 to 100`)},
		},
		{
			name: "a check given as a control",
			args: []string{"o/r", "--controls", "forbidden_tags"},
			want: want{error: equalError("unknown control names: forbidden_tags (valid: container)")},
		},
		{name: "--static in a clone", dir: clone, args: []string{"--static"}, want: want{error: assert.NoError, analyzer: wantStaticAnalyzer(def, clone, nil, nil)}},
		{
			name: "--static with --skip-controls",
			dir:  clone,
			args: []string{"--static", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantStaticAnalyzer(def, clone, nil, []string{"container"})},
		},
		{
			name: "--static with a target",
			dir:  clone,
			args: []string{"--static", "o/r"},
			want: want{error: equalError("--static reads the clone in the working directory: drop the target")},
		},
		{
			name: "--static with --ref",
			dir:  clone,
			args: []string{"--static", "--ref", "main"},
			want: want{error: equalError("--static reads the files on disk: drop --ref")},
		},
		{
			name: "--static outside a clone",
			args: []string{"--static"},
			want: want{error: errorContains("isn't one: run it inside a clone")},
		},
		{
			name: "--static in a GitLab clone",
			dir:  gitlabClone,
			args: []string{"--static"},
			want: want{error: equalError("gitlab.com is a GitLab host: run plumber analyze gitlab")},
		},
		{
			name: "--static with an unknown control",
			dir:  clone,
			args: []string{"--static", "--controls", "bogus"},
			want: want{error: equalError("unknown control names: bogus (valid: container)")},
		},
		{name: "bad path for GitHub", args: []string{"o/r/x"}, want: want{error: equalError(`a GitHub target is owner/repo (got "o/r/x" on github.com)`)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			t.Chdir(cmp.Or(tt.dir, work))
			c := newAnalyzeCommand(new(zerolog.Nop()))
			c.cmd.SetContext(t.Context())
			require.NoError(t, c.cmd.ParseFlags(tt.args))
			tt.want.error(t, c.preRunE(c.cmd, c.cmd.Flags().Args()))
			var want Analyzer
			if tt.want.analyzer != nil {
				want = tt.want.analyzer(t)
			}
			assert.Equal(t, want, c.analyzer)
		})
	}
}

func TestNewCmd(t *testing.T) {
	t.Chdir(t.TempDir())
	type want struct {
		error assert.ErrorAssertionFunc
		logs  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "no token", args: []string{"o/r"}, want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"}},
		{name: "bad path", args: []string{"o/r/x"}, want: want{error: equalError(`a GitHub target is owner/repo (got "o/r/x" on github.com)`)}},
		{
			name: "a check given as a control",
			args: []string{"o/r", "--controls", "forbidden_tags"},
			want: want{error: equalError("unknown control names: forbidden_tags (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN", "PLUMBER_CONFIG"} {
				t.Setenv(k, "")
			}
			var out, logs bytes.Buffer
			logger := zerolog.New(&logs)
			cmd := NewCmd(&logger)
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(tt.args)
			tt.want.error(t, cmd.Execute())
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}

func TestNewAnalyzer(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer func(t *testing.T) Analyzer
	}
	tests := []struct {
		name   string
		target target.Target
		ref    string
		only   []string
		skip   []string
		want   want
	}{
		{
			name:   "target, ref and controls reach the analyzer",
			target: target.Target{Host: "github.example.com", Path: "o/r"},
			ref:    "v1.0",
			skip:   []string{"container"},
			want: want{error: assert.NoError, analyzer: func(t *testing.T) Analyzer {
				t.Helper()
				a, err := githubprovider.NewAnalyzer(zerolog.Nop(), cfg.Github, "github.example.com", "o/r", "v1.0", nil, []string{"container"})
				require.NoError(t, err)
				return a
			}},
		},
		{name: "bad path", target: target.Target{Host: "github.com", Path: "o/r/x"}, want: want{error: errorContains("a GitHub target is")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := newAnalyzer(zerolog.Nop(), cfg, tt.target, tt.ref, tt.only, tt.skip)
			tt.want.error(t, err)
			if tt.want.analyzer == nil {
				assert.Nil(t, got)
				return
			}
			assert.Equal(t, tt.want.analyzer(t), got)
		})
	}
}

type fakeAnalyzer struct {
	findings []finding.Finding
	err      error
	ctx      context.Context //nolint:containedctx // the test checks which context Run got
}

func (f *fakeAnalyzer) Run(ctx context.Context) ([]finding.Finding, error) {
	f.ctx = ctx
	return f.findings, f.err
}

const emptyReport = "{\n  \"findings\": []\n}\n"

var twoFindings = []finding.Finding{{Code: "ISSUE-103", Line: 3}, {Code: "ISSUE-103", Line: 7}}

func newTestCommand(t *testing.T, a Analyzer, outFile string) (c *analyzeCommand, cmd *cobra.Command, stdout, logs *bytes.Buffer) {
	t.Helper()
	stdout, logs = &bytes.Buffer{}, &bytes.Buffer{}
	logger := zerolog.New(logs)
	c = &analyzeCommand{log: &logger, opts: analyzeOptions{Output: outFile}, analyzer: a}
	cmd = &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(stdout)
	return c, cmd, stdout, logs
}

func TestAnalyzeCommandPersistentPostRunE(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name     string
		exitCode int
		want     want
	}{
		{name: "success", exitCode: output.Success, want: want{error: assert.NoError}},
		{name: "findings", exitCode: output.IssuesFound, want: want{error: plumberError(output.IssuesFound)}},
		{name: "any other code", exitCode: 4, want: want{error: plumberError(4)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &analyzeCommand{exitCode: tt.exitCode}
			tt.want.error(t, c.persistentPostRunE(nil, nil))
		})
	}
}

func TestAnalyzeCommandExecute(t *testing.T) {
	t.Parallel()
	type want struct {
		exitCode int
		logs     string
	}
	tests := []struct {
		name     string
		exitCode int
		err      error
		want     want
	}{
		{name: "the analysis works", want: want{exitCode: output.Success}},
		{
			name: "an error is logged and exits 2",
			err:  errors.New("failed"),
			want: want{exitCode: output.Failure, logs: `{"level":"error","message":"failed"}` + "\n"},
		},
		{
			name:     "an error keeps a code already set",
			exitCode: 4,
			err:      errors.New("failed"),
			want:     want{exitCode: 4, logs: `{"level":"error","message":"failed"}` + "\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeAnalyzer{err: tt.err}
			c, cmd, _, logs := newTestCommand(t, fake, "")
			c.exitCode = tt.exitCode
			c.execute(cmd, nil)
			assert.Equal(t, tt.want.exitCode, c.exitCode)
			assert.Equal(t, tt.want.logs, logs.String())
			assert.Equal(t, t.Context(), fake.ctx)
		})
	}
}

func TestAnalyzeCommandRunAndPrint(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		stdout   []string
		logs     string
		exitCode int
	}
	tests := []struct {
		name     string
		findings []finding.Finding
		err      error
		output   string
		want     want
	}{
		{
			name:     "findings on stdout, logged, exit 1",
			findings: twoFindings,
			want: want{
				error:    assert.NoError,
				stdout:   []string{`"code": "ISSUE-103"`, `"line": 7`},
				logs:     "found 2 findings",
				exitCode: output.IssuesFound,
			},
		},
		{name: "no finding", want: want{error: assert.NoError, stdout: []string{emptyReport}}},
		{name: "the analysis fails", err: errors.New("failed"), want: want{error: equalError("failed")}},
		{
			name:     "the report can't be written",
			findings: twoFindings,
			output:   "/nonexistent/dir/report.json",
			want:     want{error: errorContains("write the report")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, cmd, stdout, logs := newTestCommand(t, &fakeAnalyzer{findings: tt.findings, err: tt.err}, tt.output)
			tt.want.error(t, c.runAndPrint(cmd))
			if len(tt.want.stdout) == 0 {
				assert.Empty(t, stdout.String())
			}
			for _, part := range tt.want.stdout {
				assert.Contains(t, stdout.String(), part)
			}
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
			assert.Equal(t, tt.want.exitCode, c.exitCode)
		})
	}
}

func TestAnalyzeCommandPrint(t *testing.T) {
	t.Parallel()
	type want struct {
		error  assert.ErrorAssertionFunc
		stdout string
		file   string
	}
	tests := []struct {
		name   string
		output string
		want   want
	}{
		{name: "stdout", want: want{error: assert.NoError, stdout: emptyReport}},
		{name: "file, nothing on stdout", output: "file", want: want{error: assert.NoError, file: emptyReport}},
		{name: "unwritable file", output: "/nonexistent/dir/report.json", want: want{error: errorContains("write the report")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			outFile := tt.output
			if outFile == "file" {
				outFile = filepath.Join(t.TempDir(), "report.json")
			}
			c, _, stdout, _ := newTestCommand(t, nil, outFile)
			tt.want.error(t, c.print(stdout, nil))
			assert.Equal(t, tt.want.stdout, stdout.String())
			if tt.output == "file" {
				data, err := os.ReadFile(outFile)
				require.NoError(t, err)
				assert.Equal(t, tt.want.file, string(data))
			}
		})
	}
}

func TestAnalyzeCommandPrintStats(t *testing.T) {
	t.Parallel()
	type want struct {
		logs string
	}
	tests := []struct {
		name     string
		findings []finding.Finding
		want     want
	}{
		{name: "no finding, no log", want: want{logs: ""}},
		{name: "findings as a warning", findings: twoFindings, want: want{logs: `{"level":"warn","message":"found 2 findings"}` + "\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, _, _, logs := newTestCommand(t, nil, "")
			c.printStats(tt.findings)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

func TestAnalyzeCommandSetExitCodeIfIssuesFound(t *testing.T) {
	t.Parallel()
	type want struct {
		exitCode int
	}
	tests := []struct {
		name     string
		findings []finding.Finding
		want     want
	}{
		{name: "no finding", want: want{exitCode: output.Success}},
		{name: "findings", findings: twoFindings, want: want{exitCode: output.IssuesFound}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &analyzeCommand{}
			c.setExitCodeIfIssuesFound(tt.findings)
			assert.Equal(t, tt.want.exitCode, c.exitCode)
		})
	}
}

func TestFindingsMessage(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		n    int
		want want
	}{
		{name: "one", n: 1, want: want{text: "found 1 finding"}},
		{name: "several", n: 2, want: want{text: "found 2 findings"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, findingsMessage(tt.n))
		})
	}
}
