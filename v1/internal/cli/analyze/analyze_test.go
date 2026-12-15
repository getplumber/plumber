package analyze

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/env"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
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
			name: "configuration named with PLUMBER_CONFIG",
			env:  map[string]string{"PLUMBER_CONFIG": v0},
			args: []string{"github", "o/r"},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "--no-config skips PLUMBER_CONFIG",
			env:  map[string]string{"PLUMBER_CONFIG": v0},
			args: []string{"github", "o/r", "--no-config"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "-c with --no-config",
			args: []string{"github", "o/r", "-c", off, "--no-config"},
			want: want{error: errorContains("[config no-config] were all set")},
		},
		{
			name: "configuration found in the working directory",
			cwd:  "found",
			args: []string{"github", "o/r"},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "bad --min-score names the flag",
			args: []string{"github", "o/r", "--min-score", "Z"},
			want: want{error: equalError(`--min-score: min_score: "Z" is not a letter from A to E`)},
		},
		{
			name: "bad PLUMBER_ANALYZE_MIN_SCORE names the variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"github", "o/r"},
			want: want{error: equalError(`PLUMBER_ANALYZE_MIN_SCORE: min_score: "Z" is not a letter from A to E`)},
		},
		{
			name: "bad min_score in the file names the file",
			args: []string{"github", "o/r", "-c", badScore},
			want: want{error: errorContains("read " + badScore + ": decode the configuration:")},
		},
		{
			name: "--min-score wins over a bad variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"github", "o/r", "--min-score", "B"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "depth gate",
			args: []string{"github", "o/r", "--min-score", "depth=C"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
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
			want: want{error: plumberError(output.Failure), logs: "GitLab needs a token"},
		},
		{name: "no subcommand", args: []string{}, want: want{error: assert.NoError, out: "Available Commands:"}},
		{
			name: "target without a subcommand",
			args: []string{"github.com/o/r"},
			want: want{error: equalError(`unknown command "github.com/o/r": run plumber analyze github <target> or plumber analyze gitlab <target>`)},
		},
		{name: "github no token", args: []string{"github", "o/r"}, want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"}},
		{name: "gitlab no token", args: []string{"gitlab", "g/p"}, want: want{error: plumberError(output.Failure), logs: "GitLab needs a token"}},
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

func wantGitHub(cfg *config.Config, host, path, ref string, only, skip []string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := github.NewAnalyzer(zerolog.Nop(), cfg.Github, host, path, ref, only, skip)
		require.NoError(t, err)
		return a
	}
}

func wantGitLab(cfg *config.Config, host, path, ref string, only, skip []string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := gitlab.NewAnalyzer(zerolog.Nop(), cfg.Gitlab, host, path, ref, only, skip)
		require.NoError(t, err)
		return a
	}
}

func TestAnalyzeCommandPreRunE(t *testing.T) {
	work := t.TempDir()
	clone, head := newClone(t, "git@github.com:o/r.git")
	glFile := writeConfig(t, "version: \"3.0\"\ngitlab:\n  container:\n    enabled: true\n")
	glCfg, _, err := env.New().Load(env.LoaderOptions{Config: glFile})
	require.NoError(t, err)
	def := config.Default()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer func(t *testing.T) Analyzer
	}
	tests := []struct {
		name string
		spec providerSpec
		env  map[string]string
		dir  string
		args []string
		want want
	}{
		{
			name: "github.com, default branch",
			spec: githubSpec,
			args: []string{"o/r"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "", nil, nil)},
		},
		{
			name: "ref from PLUMBER_ANALYZE_REF",
			spec: githubSpec,
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"o/r"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "--ref wins over PLUMBER_ANALYZE_REF",
			spec: githubSpec,
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"o/r", "--ref", "main"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "main", nil, nil)},
		},
		{
			name: "an empty --ref is unset",
			spec: githubSpec,
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"o/r", "--ref="},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "--controls",
			spec: githubSpec,
			args: []string{"o/r", "--controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "", []string{"container"}, nil)},
		},
		{
			name: "--skip-controls",
			spec: githubSpec,
			args: []string{"owner/repo", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "owner/repo", "", nil, []string{"container"})},
		},
		{
			name: "GitHub Enterprise Server",
			spec: githubSpec,
			args: []string{"https://github.corp.io/o/r"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.corp.io", "o/r", "", nil, nil)},
		},
		{
			name: "--controls on GitLab",
			spec: gitlabSpec,
			args: []string{"g/p", "--controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "gitlab.com", "g/p", "", []string{"container"}, nil)},
		},
		{
			name: "--skip-controls on GitLab",
			spec: gitlabSpec,
			args: []string{"g/s/p", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "gitlab.com", "g/s/p", "", nil, []string{"container"})},
		},
		{
			name: "GitLab group with a dot",
			spec: gitlabSpec,
			args: []string{"my.team/p"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "gitlab.com", "my.team/p", "", nil, nil)},
		},
		{
			name: "the gitlab: section of the file, at a commit, on a self-managed host",
			spec: gitlabSpec,
			args: []string{"git@code.corp.io:g/p.git", "-c", glFile, "--ref", "0123abc"},
			want: want{error: assert.NoError, analyzer: wantGitLab(glCfg, "code.corp.io", "g/p", "0123abc", nil, nil)},
		},
		{
			name: "no target: origin at HEAD",
			spec: githubSpec,
			dir:  clone,
			args: []string{},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", head, nil, nil)},
		},
		{
			name: "no target: --ref over HEAD",
			spec: githubSpec,
			dir:  clone,
			args: []string{"--ref", "v2"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v2", nil, nil)},
		},
		{
			name: "no target: PLUMBER_ANALYZE_REF over HEAD",
			spec: githubSpec,
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			dir:  clone,
			args: []string{},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "no target: origin on the other provider",
			spec: gitlabSpec,
			dir:  clone,
			args: []string{},
			want: want{error: equalError("github.com is a GitHub host: run plumber analyze github")},
		},
		{
			name: "a check given as a control",
			spec: githubSpec,
			args: []string{"o/r", "--controls", "forbidden_tags"},
			want: want{error: equalError("unknown control names: forbidden_tags (valid: container)")},
		},
		{
			name: "GitLab browser url",
			spec: gitlabSpec,
			args: []string{"https://gitlab.com/g/p/-/tree/main?ref_type=heads"},
			want: want{error: equalError(`a GitLab target is group/project, with any subgroups (got "g/p/-/tree/main" on gitlab.com)`)},
		},
		{
			name: "bad path for GitHub",
			spec: githubSpec,
			args: []string{"o/r/x"},
			want: want{error: equalError(`a GitHub target is owner/repo (got "o/r/x" on github.com)`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			t.Chdir(cmp.Or(tt.dir, work))
			c := newAnalyzeCommand(new(zerolog.Nop()), tt.spec)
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

//nolint:paralleltest // it sets the PLUMBER_ANALYZE_ variables, which the whole package shares
func TestBindScore(t *testing.T) {
	type want struct {
		error    assert.ErrorAssertionFunc
		minScore *config.MinScore
	}
	tests := []struct {
		name string
		env  map[string]string
		args []string
		want want
	}{
		{name: "nothing given", want: want{error: assert.NoError}},
		{
			name: "flags",
			args: []string{"--min-score", "static=A,depth=C"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Static: "A", Depth: "C"}},
		},
		{
			name: "variables",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "b"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Overall: "B"}},
		},
		{
			name: "a flag wins over a bad variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"--min-score", "C"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Overall: "C"}},
		},
		{
			name: "an empty flag leaves the variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"--min-score="},
			want: want{error: equalError(`PLUMBER_ANALYZE_MIN_SCORE: min_score: "Z" is not a letter from A to E`)},
		},
		{
			name: "bad --min-score",
			args: []string{"--min-score", "deep=A"},
			want: want{error: errorContains("--min-score: min_score: ")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			c := newAnalyzeCommand(new(zerolog.Nop()), githubSpec)
			require.NoError(t, c.cmd.ParseFlags(tt.args))
			fs := c.cmd.Flags()
			err := bindScore(c.env, fs, "analyze.min_score", "min-score", "PLUMBER_ANALYZE_MIN_SCORE", config.ParseMinScore)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			cfg, _, err := c.env.Load(env.LoaderOptions{NoConfig: true})
			require.NoError(t, err)
			assert.Equal(t, tt.want.minScore, cfg.Analyze.MinScore)
		})
	}
}

func TestResolveTarget(t *testing.T) {
	work := t.TempDir()
	clone, head := newClone(t, "https://gitlab.example.com/g/s/p.git")
	type want struct {
		error  assert.ErrorAssertionFunc
		target target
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
			want: want{error: assert.NoError, target: target{host: "github.com", path: "o/r"}, ref: "main"},
		},
		{
			name: "target, no ref",
			args: []string{"https://gitlab.com/g/p"},
			want: want{error: assert.NoError, target: target{host: "gitlab.com", path: "g/p"}},
		},
		{name: "bad target", args: []string{"x"}, want: want{error: equalError(`a target is owner/repo, a URL or a git remote (got "x")`)}},
		{name: "no target outside a clone", want: want{error: equalError("no target given, and " + work + " isn't a git clone: give a target, such as owner/repo")}},
		{
			name: "no target in a clone",
			dir:  clone,
			want: want{error: assert.NoError, target: target{host: "gitlab.example.com", path: "g/s/p"}, ref: head},
		},
		{
			name: "no target in a clone, with a ref",
			dir:  clone,
			ref:  "v1.0",
			want: want{error: assert.NoError, target: target{host: "gitlab.example.com", path: "g/s/p"}, ref: "v1.0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(cmp.Or(tt.dir, work))
			got, ref, err := resolveTarget(tt.args, tt.ref, "github.com")
			tt.want.error(t, err)
			assert.Equal(t, tt.want.target, got)
			assert.Equal(t, tt.want.ref, ref)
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
