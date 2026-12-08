package analyze

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/output"
	"github.com/getplumber/plumber/v1/internal/provider/github"
	"github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

// errorContains returns an assertion that the error contains s.
func errorContains(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.ErrorContains(t, err, s, msgAndArgs...)
	}
}

// equalError returns an assertion that the error is s.
func equalError(s string) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.EqualError(t, err, s, msgAndArgs...)
	}
}

// tokenVars are the environment variables the analyzers read their token
// from.
var tokenVars = []string{"GITHUB_TOKEN", "GH_TOKEN", "GITLAB_TOKEN"}

// setEnv sets the token variables to env for one test, and empties the
// others. It calls t.Setenv, so the test can't run in parallel.
func setEnv(t *testing.T, env map[string]string) {
	t.Helper()
	for _, k := range tokenVars {
		t.Setenv(k, env[k])
	}
}

// plumberError returns an assertion that the error is an *output.PlumberError
// with code.
func plumberError(code int) assert.ErrorAssertionFunc {
	return func(t assert.TestingT, err error, msgAndArgs ...any) bool {
		return assert.Equal(t, &output.PlumberError{Code: code}, err, msgAndArgs...)
	}
}

// TestNewCmd runs the command line of analyze up to the fetch, which the
// analyzers' own tests fake. An error of the arguments or the flags comes
// back from cobra; an error of the analysis is logged and exits 2. It sets
// the token variables, so it doesn't run in parallel.
//
//nolint:paralleltest // it sets the token variables, which the whole package shares
func TestNewCmd(t *testing.T) {
	type want struct {
		error assert.ErrorAssertionFunc
		logs  string // a part of the logs; empty for none
	}
	tests := []struct {
		name string
		env  map[string]string
		args []string
		want want
	}{
		{name: "no target", args: []string{}, want: want{error: errorContains("analyze takes one target")}},
		{name: "unknown flag", args: []string{"github.com/o/r", "--bogus"}, want: want{error: errorContains("unknown flag: --bogus")}},
		{
			name: "bad target",
			args: []string{"notaurl::x"},
			want: want{error: errorContains(`a target is <host>/<path>, such as github.com/owner/repo (got "notaurl::x")`)},
		},
		{
			name: "unknown control",
			env:  map[string]string{"GITHUB_TOKEN": "ght"},
			args: []string{"github.com/o/r", "--controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container.image_must_not_use_forbidden_tags)")},
		},
		{name: "github no token", args: []string{"github.com/o/r"}, want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"}},
		{name: "gitlab no token", args: []string{"gitlab.com/g/p"}, want: want{error: plumberError(output.Failure), logs: "GitLab needs a token"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			var out, logs bytes.Buffer
			cmd := NewCmd(zerolog.New(&logs))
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

// wantGitHub returns a builder of the GitHub analyzer of path with no flag
// set, for the want of a row.
func wantGitHub(path string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := github.NewAnalyzer(zerolog.Nop(), path, "", nil)
		require.NoError(t, err)
		return a
	}
}

// wantGitLab returns a builder of the GitLab analyzer of path on host with no
// flag set, for the want of a row.
func wantGitLab(host, path string) func(*testing.T) Analyzer {
	return func(t *testing.T) Analyzer {
		t.Helper()
		a, err := gitlab.NewAnalyzer(zerolog.Nop(), host, path, "", nil)
		require.NoError(t, err)
		return a
	}
}

func TestAnalyzeCommandReadArgs(t *testing.T) {
	t.Parallel()
	type want struct {
		error assert.ErrorAssertionFunc
		// analyzer builds the analyzer readArgs picks; nil when it fails.
		analyzer func(t *testing.T) Analyzer
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{
			name: "no target",
			args: nil,
			want: want{error: equalError("analyze takes one target, <host>/<path> such as github.com/owner/repo (got 0 arguments)")},
		},
		{
			name: "two targets",
			args: []string{"github.com/o/r", "gitlab.com/g/p"},
			want: want{error: equalError("analyze takes one target, <host>/<path> such as github.com/owner/repo (got 2 arguments)")},
		},
		{name: "github", args: []string{"github.com/o/r"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{name: "scheme and trailing slash", args: []string{"https://github.com/o/r/"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{name: "host in upper case", args: []string{"GitHub.com/o/r"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{name: "scheme in upper case", args: []string{"HTTPS://github.com/o/r"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{name: "http scheme", args: []string{"http://github.com/o/r"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{
			name: "other scheme",
			args: []string{"ssh://github.com/o/r"},
			want: want{error: equalError(`a target's scheme is https:// or http:// (got "ssh://github.com/o/r")`)},
		},
		{name: "www", args: []string{"www.github.com/o/r"}, want: want{error: assert.NoError, analyzer: wantGitHub("o/r")}},
		{
			name: "scheme and .git",
			args: []string{"https://github.com/owner/repo.git"},
			want: want{error: assert.NoError, analyzer: wantGitHub("owner/repo")},
		},
		{name: "gitlab", args: []string{"GitLab.com/g/p"}, want: want{error: assert.NoError, analyzer: wantGitLab("gitlab.com", "g/p")}},
		{
			name: "subgroup and .git",
			args: []string{"gitlab.com/g/s/p.git"},
			want: want{error: assert.NoError, analyzer: wantGitLab("gitlab.com", "g/s/p")},
		},
		{
			name: "unsupported host",
			args: []string{"git.example.com/g/p"},
			want: want{error: equalError("no analyzer for host git.example.com (supported: github.com, gitlab.com)")},
		},
		{name: "github owner alone", args: []string{"github.com/o"}, want: want{error: errorContains("a GitHub target is github.com/owner/repo")}},
		{name: "gitlab project without a namespace", args: []string{"gitlab.com/p"}, want: want{error: errorContains("a GitLab target is")}},
		{name: "host without a dot", args: []string{"localhost/a/b"}, want: want{error: errorContains("a target is")}},
		{name: "empty path segment", args: []string{"gitlab.com//p"}, want: want{error: errorContains("a target is")}},
		{name: "host alone", args: []string{"gitlab.com"}, want: want{error: errorContains("a target is")}},
		{name: "empty", args: []string{""}, want: want{error: errorContains("a target is")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &analyzeCommand{log: zerolog.Nop()}
			tt.want.error(t, c.readArgs(nil, tt.args))
			var want Analyzer
			if tt.want.analyzer != nil {
				want = tt.want.analyzer(t)
			}
			assert.Equal(t, want, c.analyzer)
		})
	}
}

func TestAnalyzeCommandNewAnalyzer(t *testing.T) {
	t.Parallel()
	opts := analyzeOptions{Branch: "main", Controls: []string{"container.image_must_not_use_forbidden_tags"}, Output: "report.json"}
	type want struct {
		error assert.ErrorAssertionFunc
		// analyzer builds the analyzer newAnalyzer returns; nil when it fails.
		analyzer func(t *testing.T) Analyzer
	}
	tests := []struct {
		name       string
		host, path string
		want       want
	}{
		{
			name: "github.com is GitHub, with the flags",
			host: "github.com",
			path: "o/r",
			want: want{error: assert.NoError, analyzer: func(t *testing.T) Analyzer {
				t.Helper()
				a, err := github.NewAnalyzer(zerolog.Nop(), "o/r", "main", []string{"container.image_must_not_use_forbidden_tags"})
				require.NoError(t, err)
				return a
			}},
		},
		{
			name: "a host not in the map is an error",
			host: "gitlab.example.com",
			path: "g/p",
			want: want{error: equalError("no analyzer for host gitlab.example.com (supported: github.com, gitlab.com)")},
		},
		{
			name: "gitlab.com is GitLab, with the flags",
			host: "gitlab.com",
			path: "g/p",
			want: want{error: assert.NoError, analyzer: func(t *testing.T) Analyzer {
				t.Helper()
				a, err := gitlab.NewAnalyzer(zerolog.Nop(), "gitlab.com", "g/p", "main", []string{"container.image_must_not_use_forbidden_tags"})
				require.NoError(t, err)
				return a
			}},
		},
		{name: "github path too long", host: "github.com", path: "o/r/x", want: want{error: errorContains("a GitHub target is")}},
		{name: "gitlab path too short", host: "gitlab.com", path: "p", want: want{error: errorContains("a GitLab target is")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &analyzeCommand{log: zerolog.Nop(), opts: opts}
			got, err := c.newAnalyzer(tt.host, tt.path)
			tt.want.error(t, err)
			var want Analyzer
			if tt.want.analyzer != nil {
				want = tt.want.analyzer(t)
			}
			assert.Equal(t, want, got)
		})
	}
}

// newGitHub and newGitLab have no test of their own: the rows of
// TestAnalyzeCommandNewAnalyzer run them.

// TestFactories checks that each host of the map builds its provider's
// analyzer.
func TestFactories(t *testing.T) {
	t.Parallel()
	type want struct {
		analyzer Analyzer // its type only
	}
	tests := []struct {
		name string
		host string
		path string
		want want
	}{
		{name: "github.com", host: "github.com", path: "o/r", want: want{analyzer: &github.Analyzer{}}},
		{name: "gitlab.com", host: "gitlab.com", path: "g/p", want: want{analyzer: &gitlab.Analyzer{}}},
	}
	require.Len(t, tests, len(factories), "a host of the map has no row")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			factory, ok := factories[tt.host]
			require.True(t, ok, "no factory for %s", tt.host)
			got, err := factory(&analyzeCommand{log: zerolog.Nop()}, tt.host, tt.path)
			require.NoError(t, err)
			assert.IsType(t, tt.want.analyzer, got)
		})
	}
}

// fakeAnalyzer records the context it runs with and returns findings and
// err.
type fakeAnalyzer struct {
	findings []finding.Finding
	err      error
	ctx      context.Context //nolint:containedctx // the test checks which context Run got
}

func (f *fakeAnalyzer) Run(ctx context.Context) ([]finding.Finding, error) {
	f.ctx = ctx
	return f.findings, f.err
}

// emptyReport is the report of a run without findings.
const emptyReport = "{\n  \"findings\": []\n}\n"

// twoFindings are the findings of a fake analysis.
var twoFindings = []finding.Finding{{Code: "ISSUE-103", Line: 3}, {Code: "ISSUE-103", Line: 7}}

// newTestCommand returns an analyze command around a, with --output set to
// output, whose stdout and logs go to the returned buffers.
func newTestCommand(t *testing.T, a Analyzer, outFile string) (c *analyzeCommand, cmd *cobra.Command, stdout, logs *bytes.Buffer) {
	t.Helper()
	stdout, logs = &bytes.Buffer{}, &bytes.Buffer{}
	c = &analyzeCommand{log: zerolog.New(logs), opts: analyzeOptions{Output: outFile}, analyzer: a}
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

// TestAnalyzeCommandExecute checks that execute logs the error of the run
// and keeps its exit code. The analyzer is a fake: the analyzers have their
// own tests.
func TestAnalyzeCommandExecute(t *testing.T) {
	t.Parallel()
	type want struct {
		exitCode int
		logs     string // the logs; empty for none
	}
	tests := []struct {
		name     string
		exitCode int // before execute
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
		stdout   []string // parts of stdout; none means stdout is empty
		logs     string   // a part of the logs; empty for none
		exitCode int
	}
	tests := []struct {
		name     string
		findings []finding.Finding
		err      error
		output   string // --output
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
		file   string // the report file; checked when output is "file"
	}
	tests := []struct {
		name   string
		output string // --output; "file" is a file of the test's temporary directory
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
