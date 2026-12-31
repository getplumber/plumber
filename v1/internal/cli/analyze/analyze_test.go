package analyze

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/exitcode"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/git/gittest"
	"github.com/getplumber/plumber/v1/internal/plan"
	"github.com/getplumber/plumber/v1/internal/report"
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

func exitError(code int) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.Equal(t, &exitcode.Error{Code: code}, err, msgAndArgs...)
	}
}

var envVars = []string{
	"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN", "PLUMBER_CONFIG",
	"PLUMBER_ANALYZE_MIN_SCORE", "PLUMBER_ANALYZE_REF", "PLUMBER_ANALYZE_PROVIDER",
}

func setEnv(t *testing.T, vars map[string]string) {
	t.Helper()
	for _, k := range envVars {
		t.Setenv(k, vars[k])
	}
}

func writeFile(t *testing.T, path, body string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestNewCmd(t *testing.T) {
	gittest.Isolate(t)
	conf := t.TempDir()
	v0 := writeFile(t, filepath.Join(conf, "v0.yaml"), "version: \"2.0\"\n")
	off := writeFile(t, filepath.Join(conf, "off.yaml"), "version: \"3.0\"\ngithub:\n  workflow:\n    container:\n      enabled: false\n")
	onlyGitLab := writeFile(t, filepath.Join(conf, "gitlab.yaml"), "version: \"3.0\"\ngitlab:\n  ci:\n    image:\n      enabled: true\n")
	badScore := writeFile(t, filepath.Join(conf, "bad.yaml"), "version: \"3.0\"\nanalyze:\n  min_score: Z\n")
	ciFile := writeFile(t, filepath.Join(conf, "ci-file.yaml"), "version: \"3.0\"\ngitlab:\n  ci:\n    file: ci/main.yml\n")
	allOff := writeFile(t, filepath.Join(conf, "all-off.yaml"), "version: \"3.0\"\ngithub:\n  workflow:\n    uses:\n      enabled: false\n    container:\n      enabled: false\n    services:\n      enabled: false\n    env:\n      enabled: false\n    run:\n      enabled: false\n    jobs:\n      enabled: false\n    runners:\n      enabled: false\n    secrets:\n      enabled: false\n    triggers:\n      enabled: false\n    permissions:\n      enabled: false\n    syntax:\n      enabled: false\ngitlab:\n  ci:\n    image:\n      enabled: false\n    services:\n      enabled: false\n    cache:\n      enabled: false\n    script:\n      enabled: false\n    variables:\n      enabled: false\n    jobs:\n      enabled: false\n    runners:\n      enabled: false\n    include:\n      enabled: false\n    run:\n      enabled: false\n")
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Setenv("GIT_CEILING_DIRECTORIES", work)
	writeFile(t, filepath.Join(work, "found", config.DefaultFile), "version: \"2.0\"\n")
	writeFile(t, filepath.Join(work, "both", ".github", "workflows", "ci.yml"), "jobs:\n  build:\n    container: node:22\n")
	writeFile(t, filepath.Join(work, "both", ".gitlab-ci.yml"), "build:\n  image: alpine@sha256:0\n")
	writeFile(t, filepath.Join(work, "clean", ".gitlab-ci.yml"), "build:\n  image: alpine@sha256:0\n")
	writeFile(t, filepath.Join(work, "custom", "ci", "main.yml"), "include: ci/jobs.yml\n")
	writeFile(t, filepath.Join(work, "custom", "ci", "jobs.yml"), "build:\n  image: alpine:latest\n")
	require.NoError(t, os.Mkdir(filepath.Join(work, "empty"), 0o750))
	type want struct {
		error assert.ErrorAssertionFunc
		logs  string
		out   string
	}
	tests := []struct {
		name     string
		env      map[string]string
		cwd      string
		args     []string
		canceled bool
		want     want
	}{
		{name: "no target outside a clone", cwd: "empty", args: []string{}, want: want{error: errorContains("isn't a git clone")}},
		{name: "interrupted before the analysis", cwd: "empty", args: []string{}, canceled: true, want: want{error: equalError("interrupted")}},
		{name: "two targets", args: []string{"o/r", "g/p"}, want: want{error: errorContains("accepts at most 1 arg(s), received 2")}},
		{name: "unknown flag", args: []string{"o/r", "--bogus"}, want: want{error: errorContains("unknown flag: --bogus")}},
		{name: "--branch is gone", args: []string{"o/r", "--branch", "main"}, want: want{error: errorContains("unknown flag: --branch")}},
		{name: "--static is gone", args: []string{"--static"}, want: want{error: errorContains("unknown flag: --static")}},
		{
			name: "bad target",
			args: []string{"notaurl::x"},
			want: want{error: errorContains(`a target is owner/repo, a URL or a git remote (got "notaurl::x")`)},
		},
		{name: "path with no provider", args: []string{"o/r"}, want: want{error: equalError("o/r names no host: give --provider github or --provider gitlab")}},
		{
			name: "unknown control",
			args: []string{"o/r", "--provider", "github", "--controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: "), logs: "github.com/o/r: 0 API requests sent"},
		},
		{
			name: "control of the other provider",
			args: []string{"o/r", "--provider", "github", "--controls", "gitlab.ci.image"},
			want: want{error: equalError("controls that no analyzer of this run has: gitlab.ci.image"), logs: "github.com/o/r: 0 API requests sent"},
		},
		{
			name: "--controls with --skip-controls",
			args: []string{"o/r", "--provider", "github", "--controls", "github.workflow.container", "--skip-controls", "github.workflow.container"},
			want: want{error: equalError("--controls and --skip-controls can't be used together")},
		},
		{name: "v0 configuration", args: []string{"o/r", "-c", v0}, want: want{error: errorContains(`run "plumber config migrate"`)}},
		{
			name: "control turned off in the configuration",
			args: []string{"https://github.com/o/r", "--config", off, "--controls", "github.workflow.container"},
			want: want{error: equalError("controls turned off in the configuration: github.workflow.container"), logs: "github.com/o/r: 0 API requests sent"},
		},
		{name: "missing configuration named with -c", args: []string{"o/r", "-c", "missing.yaml"}, want: want{error: errorContains("missing.yaml")}},
		{
			name:     "PLUMBER_CONFIG is ignored",
			env:      map[string]string{"PLUMBER_CONFIG": v0},
			args:     []string{"o/r", "--provider", "github"},
			canceled: true,
			want:     want{error: exitError(exitcode.Fatal), logs: "Export GITHUB_TOKEN"},
		},
		{
			name: "PLUMBER_ANALYZE_PROVIDER is ignored",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "github"},
			args: []string{"o/r"},
			want: want{error: equalError("o/r names no host: give --provider github or --provider gitlab")},
		},
		{name: "configuration found in the working directory", cwd: "found", args: []string{"o/r"}, want: want{error: errorContains(`run "plumber config migrate"`)}},
		{
			name: "bad --min-score names the flag",
			args: []string{"o/r", "--min-score", "Z"},
			want: want{error: equalError(`--min-score: "Z" is not a number from 0 to 100, or a letter from A to E`)},
		},
		{
			name: "bad min_score in the file names the file",
			args: []string{"o/r", "-c", badScore},
			want: want{error: errorContains("read " + badScore + ": decode the configuration:")},
		},
		{
			name:     "--min-score replaces min_score from the file",
			args:     []string{"o/r", "--provider", "github", "-c", badScore, "--min-score", "80"},
			canceled: true,
			want:     want{error: exitError(exitcode.Fatal), logs: "Export GITHUB_TOKEN"},
		},
		{name: "--resolve-depth is gone", args: []string{"o/r", "--resolve-depth", "1"}, want: want{error: errorContains("unknown flag: --resolve-depth")}},
		{
			name: "--provider against the host",
			args: []string{"https://github.com/o/r", "--provider", "gitlab"},
			want: want{error: equalError("github.com is a GitHub host: drop --provider gitlab")},
		},
		{
			name: "host without a scheme",
			args: []string{"github.com/o/r", "--provider", "github"},
			want: want{error: equalError(`a target names its host with a URL: write "https://github.com/o/r"`)},
		},
		{
			name:     "self-managed GitLab",
			args:     []string{"https://gitlab.corp.io/g/p"},
			canceled: true,
			want:     want{error: exitError(exitcode.Fatal), logs: "Export GITLAB_TOKEN"},
		},
		{
			name:     "provider from the configuration file",
			args:     []string{"https://code.corp.io/g/p", "-c", onlyGitLab},
			canceled: true,
			want:     want{error: exitError(exitcode.Fatal), logs: "Export GITLAB_TOKEN"},
		},
		{
			name: "bad GitHub path",
			args: []string{"https://github.com/o/r/x"},
			want: want{error: equalError(`a GitHub target is owner/repo (got "o/r/x" on github.com)`)},
		},
		{name: "github no token", args: []string{"https://github.com/o/r"}, canceled: true, want: want{error: exitError(exitcode.Fatal), logs: "Export GITHUB_TOKEN"}},
		{name: "gitlab no token", args: []string{"g/p", "--provider", "gitlab"}, canceled: true, want: want{error: exitError(exitcode.Fatal), logs: "Export GITLAB_TOKEN"}},
		{
			name: "offline with a target",
			cwd:  "both",
			args: []string{"--offline", "o/r", "--ref", "main"},
			want: want{error: equalError("--offline reads the files of the working directory, with no provider: drop a target and --ref")},
		},
		{
			name: "offline, nothing to analyze",
			cwd:  "empty",
			args: []string{"--offline"},
			want: want{error: equalError("nothing to analyze in " + filepath.Join(work, "empty") + ": no file of github (.github/workflows, ...), gitlab (.gitlab-ci.yml) or mise (no check turned on)")},
		},
		{
			name: "offline, findings of every analyzer merged",
			cwd:  "both",
			args: []string{"--offline", "-o", "-"},
			want: want{error: exitError(exitcode.BelowMinimum), logs: "found 2 findings", out: `"analyzer": "github"`},
		},
		{
			name: "offline, one analyzer",
			cwd:  "both",
			args: []string{"--offline", "--controls", "gitlab.ci.image", "-o", "-"},
			want: want{error: assert.NoError, logs: "analyzers: gitlab", out: "\"findings\": []"},
		},
		{
			name: "--ci-file with a target",
			args: []string{"g/p", "--provider", "gitlab", "--ci-file", "ci/main.yml"},
			want: want{error: equalError("--ci-file works with --offline only: a remote run reads the CI file the GitLab project names")},
		},
		{
			name: "offline, --ci-file and its include:local",
			cwd:  "custom",
			args: []string{"--offline", "--ci-file", "ci/main.yml", "-o", "-"},
			want: want{error: exitError(exitcode.BelowMinimum), logs: "found 2 findings", out: `"file": "ci/jobs.yml"`},
		},
		{
			name: "offline, gitlab.ci.file",
			cwd:  "custom",
			args: []string{"--offline", "-c", ciFile, "-o", "-"},
			want: want{error: exitError(exitcode.BelowMinimum), logs: "found 2 findings", out: `"file": "ci/jobs.yml"`},
		},
		{
			name: "offline, the CI file named isn't there",
			cwd:  "empty",
			args: []string{"--offline", "--ci-file", "ci/main.yml"},
			want: want{error: equalError("nothing to analyze in " + filepath.Join(work, "empty") + ": no file of github (.github/workflows, ...), gitlab (ci/main.yml) or mise (no check turned on)")},
		},
		{
			name: "offline, every control turned off in the configuration",
			cwd:  "both",
			args: []string{"--offline", "-c", allOff, "-o", "-"},
			want: want{error: assert.NoError, logs: "every control is turned off in the configuration", out: "\"findings\": []"},
		},
		{
			name: "offline, every control skipped",
			cwd:  "both",
			args: []string{"--offline", "--skip-controls", "github.workflow,github.repository,gitlab.ci,gitlab.project,mise"},
			want: want{error: equalError("no control to run")},
		},
		{name: "--findings with the JSON on stdout", args: []string{"--offline", "--findings", "-o", "-"}, want: want{error: errorContains("--findings changes the text report")}},
		{
			name: "offline, a control of an analyzer with no files",
			cwd:  "clean",
			args: []string{"--offline", "--controls", "github.workflow.container"},
			want: want{error: equalError("controls that no analyzer of this run has: github.workflow.container")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			t.Chdir(filepath.Join(work, tt.cwd))
			var out, logs bytes.Buffer
			logger := zerolog.New(&logs)
			cmd := NewCmd(&logger, "1.0.0")
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(tt.args)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.canceled {
				cancel()
			}
			tt.want.error(t, cmd.ExecuteContext(ctx))
			assert.Contains(t, out.String(), tt.want.out)
			if tt.want.logs == "" {
				assert.Empty(t, logs.String())
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}

type fakeProvider struct{}

func (fakeProvider) String() string { return "github.com/o/r" }

func (fakeProvider) Name() string { return "github" }

func (fakeProvider) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }

func (fakeProvider) Close() error { return nil }

type fakeWorkspace struct {
	files    fs.FS
	err      error
	closeErr error
	paths    []string
}

func (f *fakeWorkspace) Files(_ context.Context, paths []string) (fs.FS, error) {
	f.paths = paths
	return f.files, f.err
}

func (*fakeWorkspace) Fetch(context.Context, []string) ([]string, error) { return nil, nil }

func (*fakeWorkspace) Tracked(_ context.Context, paths []string) []string { return paths }

func (f *fakeWorkspace) Close() error { return f.closeErr }

func (*fakeWorkspace) String() string { return "workspace" }

const (
	cleanReport = "{\n  \"plumberScore\": {\n    \"grade\": \"A\",\n    \"points\": 100\n  },\n  \"findings\": []\n}\n"
	cleanLog    = `{"level":"info","message":"Plumber Score 100 / 100 (A): nothing significant"}` + "\n"
	lowScoreLog = `{"level":"warn","message":"found 1 finding"}` + "\n" +
		`{"level":"warn","message":"Plumber Score 89 / 100 (B), below the minimum of 100: no way in from outside, but protections are missing\n  to accept this score, run with --min-score B (or --min-score 89), or set it in .plumber.yaml:\n    analyze:\n      min_score: B"}` + "\n"
	emptyReport = "{\n  \"findings\": []\n}\n"
)

var twoFindings = []finding.Finding{{Code: "GH-WORKFLOW-CONTAINER-2", Line: 3}, {Code: "GH-WORKFLOW-CONTAINER-2", Line: 7}}

func newTestCommand(t *testing.T, ws *fakeWorkspace, outFile string) (c *analyzeCommand, cmd *cobra.Command, stdout, logs *bytes.Buffer) {
	t.Helper()
	stdout, logs = &bytes.Buffer{}, &bytes.Buffer{}
	logger := zerolog.New(logs).Level(zerolog.InfoLevel)
	c = &analyzeCommand{log: &logger, minScore: defaultMinScore, opts: analyzeOptions{Output: outFile}}
	if ws == nil {
		ws = &fakeWorkspace{}
	}
	built, err := plan.New(t.Context(), plan.Options{
		Log:       logger,
		Analyzers: registry.Build(config.Default()),
		Workspace: ws,
		Provider:  fakeProvider{},
		Only:      []string{"github.workflow.container"},
	})
	require.NoError(t, err)
	c.plan = built
	cmd = &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(stdout)
	return c, cmd, stdout, logs
}

func workflows(body string) fstest.MapFS {
	return fstest.MapFS{".github/workflows/ci.yml": {Data: []byte(body)}}
}

func TestAnalyzeCommandRunE(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
		logs  string
	}
	tests := []struct {
		name      string
		workspace *fakeWorkspace
		want      want
	}{
		{name: "the analysis works", workspace: &fakeWorkspace{files: workflows("jobs: {}\n")}, want: want{error: assert.NoError, logs: cleanLog}},
		{
			name:      "an error is logged and exits 2",
			workspace: &fakeWorkspace{err: errors.New("failed")},
			want:      want{error: exitError(exitcode.Fatal), logs: `{"level":"error","message":"failed"}` + "\n"},
		},
		{
			name:      "the workspace can't be closed after a score too low",
			workspace: &fakeWorkspace{files: workflows("jobs:\n  build:\n    container: node:22\n"), closeErr: errors.New("busy")},
			want:      want{error: exitError(exitcode.BelowMinimum), logs: lowScoreLog + `{"level":"error","message":"busy"}` + "\n"},
		},
		{
			name:      "the workspace can't be closed",
			workspace: &fakeWorkspace{files: workflows("jobs: {}\n"), closeErr: errors.New("busy")},
			want:      want{error: exitError(exitcode.Fatal), logs: cleanLog + `{"level":"error","message":"busy"}` + "\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, cmd, _, logs := newTestCommand(t, tt.workspace, stdout)
			tt.want.error(t, c.runE(cmd, nil))
			assert.Equal(t, tt.want.logs, logs.String())
			assert.Equal(t, []string{"/.github/workflows/*", "action.yaml", "action.yml"}, tt.workspace.paths)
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
		name      string
		workspace *fakeWorkspace
		output    string
		canceled  bool
		want      want
	}{
		{
			name:      "findings on stdout, logged, exit 1",
			workspace: &fakeWorkspace{files: workflows("jobs:\n  build:\n    container: node:22\n")},
			want: want{
				error:    assert.NoError,
				stdout:   []string{`"code": "GH-WORKFLOW-CONTAINER-2"`, `"analyzer": "github"`, `"line": 3`},
				logs:     "found 1 finding",
				exitCode: exitcode.BelowMinimum,
			},
		},
		{name: "no finding", workspace: &fakeWorkspace{files: workflows("jobs: {}\n")}, want: want{error: assert.NoError, stdout: []string{cleanReport}, logs: "Plumber Score 100 / 100 (A)"}},
		{name: "the files can't be read", workspace: &fakeWorkspace{err: errors.New("failed")}, want: want{exitCode: exitcode.Fatal, error: equalError("failed")}},
		{
			name:      "the analysis fails",
			workspace: &fakeWorkspace{files: fstest.MapFS{".github/workflows": {Data: []byte("x")}}},
			want:      want{exitCode: exitcode.Fatal, error: errorContains("github: read .github/workflows")},
		},
		{
			name:      "interrupted: no report",
			workspace: &fakeWorkspace{files: workflows("jobs: {}\n")},
			canceled:  true,
			want:      want{exitCode: exitcode.Fatal, error: equalError("interrupted")},
		},
		{
			name:      "the report can't be written",
			workspace: &fakeWorkspace{files: workflows("jobs:\n  build:\n    container: node:22\n")},
			output:    "/nonexistent/dir/report.json",
			want:      want{exitCode: exitcode.Fatal, error: errorContains("write the report"), stdout: []string{"GH-WORKFLOW-CONTAINER-2"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, cmd, stdout, logs := newTestCommand(t, tt.workspace, cmp.Or(tt.output, stdout))
			if tt.canceled {
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				cmd.SetContext(ctx)
			}
			code, err := c.runAndPrint(cmd)
			tt.want.error(t, err)
			if len(tt.want.stdout) == 0 {
				assert.Empty(t, stdout.String())
			}
			for _, part := range tt.want.stdout {
				assert.Contains(t, stdout.String(), part)
			}
			assert.Contains(t, logs.String(), tt.want.logs)
			assert.Equal(t, tt.want.exitCode, code)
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
		{name: "the text report", want: want{error: assert.NoError, stdout: "No score: no check ran"}},
		{name: "JSON on stdout", output: "-", want: want{error: assert.NoError, stdout: emptyReport}},
		{name: "JSON in a file, and the text report", output: "file", want: want{error: assert.NoError, stdout: "No score: no check ran", file: emptyReport}},
		{name: "unwritable file", output: "/nonexistent/dir/report.json", want: want{error: errorContains("write the report"), stdout: "No score: no check ran"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			outFile := tt.output
			if outFile == "file" {
				outFile = filepath.Join(t.TempDir(), "report.json")
			}
			c, cmd, stdout, _ := newTestCommand(t, nil, outFile)
			tt.want.error(t, c.print(cmd, report.Report{}))
			assert.Contains(t, stdout.String(), tt.want.stdout)
			if tt.output == "file" {
				data, err := os.ReadFile(outFile)
				require.NoError(t, err)
				assert.Equal(t, tt.want.file, string(data))
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()
	degraded := []report.Degradation{{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true}}
	type want struct {
		code int
	}
	tests := []struct {
		name   string
		report report.Report
		want   want
	}{
		{name: "no finding", want: want{code: exitcode.Passed}},
		{name: "a score too low", report: report.Report{Score: &report.Score{Points: 70}}, want: want{code: exitcode.BelowMinimum}},
		{name: "a score high enough", report: report.Report{Score: &report.Score{Points: 71}}, want: want{code: exitcode.Passed}},
		{name: "no score", report: report.Report{Findings: twoFindings}, want: want{code: exitcode.Passed}},
		{name: "degraded outranks the score", report: report.Report{Score: &report.Score{Points: 70}, Degraded: degraded}, want: want{code: exitcode.Degraded}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{code: exitCode(tt.report, 71)})
		})
	}
}
