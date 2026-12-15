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
	"PLUMBER_ANALYZE_MIN_SCORE", "PLUMBER_ANALYZE_RESOLVE_DEPTH", "PLUMBER_ANALYZE_REF", "PLUMBER_ANALYZE_PROVIDER",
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
	}
	tests := []struct {
		name string
		env  map[string]string
		cwd  string
		args []string
		want want
	}{
		{name: "no target outside a clone", args: []string{}, want: want{error: errorContains("no target given, and " + work + " isn't a git clone")}},
		{name: "two targets", args: []string{"github.com/o/r", "gitlab.com/g/p"}, want: want{error: errorContains("accepts at most 1 arg(s), received 2")}},
		{name: "unknown flag", args: []string{"github.com/o/r", "--bogus"}, want: want{error: errorContains("unknown flag: --bogus")}},
		{name: "--branch is gone", args: []string{"github.com/o/r", "--branch", "main"}, want: want{error: errorContains("unknown flag: --branch")}},
		{
			name: "bad target",
			args: []string{"notaurl::x"},
			want: want{error: errorContains(`a target is <host>/<path>, such as github.com/owner/repo (got "notaurl::x")`)},
		},
		{
			name: "unknown control",
			args: []string{"github.com/o/r", "--controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "unknown control to skip",
			args: []string{"gitlab.com/g/p", "--skip-controls", "bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "--controls with --skip-controls",
			args: []string{"github.com/o/r", "--controls", "container", "--skip-controls", "container"},
			want: want{error: equalError("--controls and --skip-controls can't be used together")},
		},
		{
			name: "v0 configuration",
			args: []string{"github.com/o/r", "-c", v0},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "control turned off in the configuration",
			args: []string{"github.com/o/r", "--config", off, "--controls", "container"},
			want: want{error: errorContains("controls turned off in the configuration: container")},
		},
		{
			name: "missing configuration named with -c",
			args: []string{"github.com/o/r", "-c", "missing.yaml"},
			want: want{error: errorContains("missing.yaml")},
		},
		{
			name: "configuration named with PLUMBER_CONFIG",
			env:  map[string]string{"PLUMBER_CONFIG": v0},
			args: []string{"github.com/o/r"},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "--no-config skips PLUMBER_CONFIG",
			env:  map[string]string{"PLUMBER_CONFIG": v0},
			args: []string{"github.com/o/r", "--no-config"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "-c with --no-config",
			args: []string{"github.com/o/r", "-c", off, "--no-config"},
			want: want{error: errorContains("[config no-config] were all set")},
		},
		{
			name: "configuration found in the working directory",
			cwd:  "found",
			args: []string{"github.com/o/r"},
			want: want{error: errorContains(`run "plumber config migrate"`)},
		},
		{
			name: "bad --min-score names the flag",
			args: []string{"github.com/o/r", "--min-score", "Z"},
			want: want{error: equalError(`--min-score: min_score: "Z" is not a letter from A to E`)},
		},
		{
			name: "bad PLUMBER_ANALYZE_MIN_SCORE names the variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"github.com/o/r"},
			want: want{error: equalError(`PLUMBER_ANALYZE_MIN_SCORE: min_score: "Z" is not a letter from A to E`)},
		},
		{
			name: "bad min_score in the file names the file",
			args: []string{"github.com/o/r", "-c", badScore},
			want: want{error: errorContains("read " + badScore + ": decode the configuration:")},
		},
		{
			name: "--min-score wins over a bad variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z"},
			args: []string{"github.com/o/r", "--min-score", "B"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "bad --resolve-depth names the flag",
			args: []string{"github.com/o/r", "--resolve-depth", "deep"},
			want: want{error: equalError(`--resolve-depth: resolve_depth: "deep" is neither a number nor "max"`)},
		},
		{
			name: "bad PLUMBER_ANALYZE_RESOLVE_DEPTH names the variable",
			env:  map[string]string{"PLUMBER_ANALYZE_RESOLVE_DEPTH": "-1"},
			args: []string{"github.com/o/r"},
			want: want{error: equalError("PLUMBER_ANALYZE_RESOLVE_DEPTH: resolve_depth: -1 is negative")},
		},
		{
			name: "depth gate at depth 0",
			args: []string{"github.com/o/r", "--min-score", "depth=C"},
			want: want{error: equalError("min_score: a depth gate needs resolve_depth above 0")},
		},
		{
			name: "depth gate with a depth",
			args: []string{"github.com/o/r", "--min-score", "depth=C", "--resolve-depth", "1"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "unknown provider",
			args: []string{"github.com/o/r", "--provider", "bitbucket"},
			want: want{error: equalError(`--provider must be github or gitlab (got "bitbucket")`)},
		},
		{
			name: "provider contradicts the host",
			args: []string{"github.com/o/r", "--provider", "gitlab"},
			want: want{error: equalError("--provider gitlab contradicts github.com")},
		},
		{
			name: "bad PLUMBER_ANALYZE_PROVIDER names the variable",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "bitbucket"},
			args: []string{"code.corp.io/g/p"},
			want: want{error: equalError(`PLUMBER_ANALYZE_PROVIDER must be github or gitlab (got "bitbucket")`)},
		},
		{
			name: "PLUMBER_ANALYZE_PROVIDER contradicts the host",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "gitlab"},
			args: []string{"github.com/o/r"},
			want: want{error: equalError("PLUMBER_ANALYZE_PROVIDER gitlab contradicts github.com")},
		},
		{
			name: "--provider wins over a bad PLUMBER_ANALYZE_PROVIDER",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "bitbucket"},
			args: []string{"github.com/o/r", "--provider", "github"},
			want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"},
		},
		{
			name: "host with no provider",
			args: []string{"git.example.com/g/p"},
			want: want{error: equalError("can't tell the provider of git.example.com: pass --provider github or --provider gitlab")},
		},
		{
			name: "PLUMBER_ANALYZE_PROVIDER picks GitLab",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "gitlab"},
			args: []string{"code.corp.io/g/p"},
			want: want{error: plumberError(output.Failure), logs: "GitLab needs a token"},
		},
		{name: "github no token", args: []string{"github.com/o/r"}, want: want{error: plumberError(output.Failure), logs: "GitHub needs a token"}},
		{name: "gitlab no token", args: []string{"gitlab.com/g/p"}, want: want{error: plumberError(output.Failure), logs: "GitLab needs a token"}},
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
		env  map[string]string
		dir  string
		args []string
		want want
	}{
		{
			name: "github.com, default branch",
			args: []string{"github.com/o/r"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "", nil, nil)},
		},
		{
			name: "ref from PLUMBER_ANALYZE_REF",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"github.com/o/r"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "--ref wins over PLUMBER_ANALYZE_REF",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"github.com/o/r", "--ref", "main"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "main", nil, nil)},
		},
		{
			name: "an empty --ref is unset",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			args: []string{"github.com/o/r", "--ref="},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "--controls",
			args: []string{"github.com/o/r", "--controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "", []string{"container"}, nil)},
		},
		{
			name: "--skip-controls",
			args: []string{"github.com/owner/repo", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "owner/repo", "", nil, []string{"container"})},
		},
		{
			name: "--controls on GitLab",
			args: []string{"gitlab.com/g/p", "--controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "gitlab.com", "g/p", "", []string{"container"}, nil)},
		},
		{
			name: "--skip-controls on GitLab",
			args: []string{"gitlab.com/g/s/p", "--skip-controls", "container"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "gitlab.com", "g/s/p", "", nil, []string{"container"})},
		},
		{
			name: "PLUMBER_ANALYZE_PROVIDER on a host that doesn't tell",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "gitlab"},
			args: []string{"code.corp.io/g/p"},
			want: want{error: assert.NoError, analyzer: wantGitLab(def, "code.corp.io", "g/p", "", nil, nil)},
		},
		{
			name: "--provider wins over PLUMBER_ANALYZE_PROVIDER",
			env:  map[string]string{"PLUMBER_ANALYZE_PROVIDER": "gitlab"},
			args: []string{"code.corp.io/o/r", "--provider", "GitHub"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "code.corp.io", "o/r", "", nil, nil)},
		},
		{
			name: "the gitlab: section of the file, at a commit",
			args: []string{"code.corp.io/g/p", "-c", glFile, "--ref", "0123abc"},
			want: want{error: assert.NoError, analyzer: wantGitLab(glCfg, "code.corp.io", "g/p", "0123abc", nil, nil)},
		},
		{
			name: "no target: origin at HEAD",
			dir:  clone,
			args: []string{},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", head, nil, nil)},
		},
		{
			name: "no target: --ref over HEAD",
			dir:  clone,
			args: []string{"--ref", "v2"},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v2", nil, nil)},
		},
		{
			name: "no target: PLUMBER_ANALYZE_REF over HEAD",
			env:  map[string]string{"PLUMBER_ANALYZE_REF": "v1.0"},
			dir:  clone,
			args: []string{},
			want: want{error: assert.NoError, analyzer: wantGitHub(def, "github.com", "o/r", "v1.0", nil, nil)},
		},
		{
			name: "a check given as a control",
			args: []string{"github.com/o/r", "--controls", "forbidden_tags"},
			want: want{error: equalError("unknown control names: forbidden_tags (valid: container)")},
		},
		{
			name: "GitLab browser url",
			args: []string{"https://gitlab.com/g/p/-/tree/main?ref_type=heads"},
			want: want{error: equalError(`a GitLab target is <host>/<namespace>/<project> (got "gitlab.com/g/p/-/tree/main")`)},
		},
		{
			name: "bad path for GitHub",
			args: []string{"github.com/o/r/x"},
			want: want{error: errorContains("a GitHub target is <host>/owner/repo")},
		},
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

//nolint:paralleltest // it sets the PLUMBER_ANALYZE_ variables, which the whole package shares
func TestBindScore(t *testing.T) {
	type want struct {
		error        assert.ErrorAssertionFunc
		minScore     *config.MinScore
		resolveDepth config.ResolveDepth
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
			args: []string{"--min-score", "static=A,depth=C", "--resolve-depth", "max"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Static: "A", Depth: "C"}, resolveDepth: config.ResolveDepth{Max: true}},
		},
		{
			name: "variables",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "b", "PLUMBER_ANALYZE_RESOLVE_DEPTH": "2"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Overall: "B"}, resolveDepth: config.ResolveDepth{Levels: 2}},
		},
		{
			name: "a flag wins over a bad variable",
			env:  map[string]string{"PLUMBER_ANALYZE_MIN_SCORE": "Z", "PLUMBER_ANALYZE_RESOLVE_DEPTH": "deep"},
			args: []string{"--min-score", "C", "--resolve-depth", "1"},
			want: want{error: assert.NoError, minScore: &config.MinScore{Overall: "C"}, resolveDepth: config.ResolveDepth{Levels: 1}},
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
		{
			name: "bad --resolve-depth",
			args: []string{"--resolve-depth", "-2"},
			want: want{error: equalError("--resolve-depth: resolve_depth: -2 is negative")},
		},
		{
			name: "bad PLUMBER_ANALYZE_RESOLVE_DEPTH",
			env:  map[string]string{"PLUMBER_ANALYZE_RESOLVE_DEPTH": "deep"},
			want: want{error: equalError(`PLUMBER_ANALYZE_RESOLVE_DEPTH: resolve_depth: "deep" is neither a number nor "max"`)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setEnv(t, tt.env)
			c := newAnalyzeCommand(new(zerolog.Nop()))
			require.NoError(t, c.cmd.ParseFlags(tt.args))
			fs := c.cmd.Flags()
			err := bindScore(c.env, fs, "analyze.min_score", "min-score", "PLUMBER_ANALYZE_MIN_SCORE", config.ParseMinScore)
			if err == nil {
				err = bindScore(c.env, fs, "analyze.resolve_depth", "resolve-depth", "PLUMBER_ANALYZE_RESOLVE_DEPTH", config.ParseResolveDepth)
			}
			tt.want.error(t, err)
			if err != nil {
				return
			}
			cfg, _, err := c.env.Load(env.LoaderOptions{NoConfig: true})
			require.NoError(t, err)
			assert.Equal(t, tt.want.minScore, cfg.Analyze.MinScore)
			assert.Equal(t, tt.want.resolveDepth, cfg.Analyze.ResolveDepth)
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
			args: []string{"github.com/o/r"},
			ref:  "main",
			want: want{error: assert.NoError, target: target{host: "github.com", path: "o/r"}, ref: "main"},
		},
		{
			name: "target, no ref",
			args: []string{"gitlab.com/g/p"},
			want: want{error: assert.NoError, target: target{host: "gitlab.com", path: "g/p"}},
		},
		{name: "bad target", args: []string{"x"}, want: want{error: errorContains("a target is <host>/<path>")}},
		{name: "no target outside a clone", want: want{error: equalError("no target given, and " + work + " isn't a git clone: give a target, such as github.com/owner/repo")}},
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
			got, ref, err := resolveTarget(tt.args, tt.ref)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.target, got)
			assert.Equal(t, tt.want.ref, ref)
		})
	}
}

func TestFactories(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer Analyzer
	}
	tests := []struct {
		name     string
		provider string
		target   target
		want     want
	}{
		{
			name:     "github",
			provider: providerGitHub,
			target:   target{host: "github.example.com", path: "o/r"},
			want:     want{error: assert.NoError, analyzer: &github.Analyzer{}},
		},
		{
			name:     "github path too long",
			provider: providerGitHub,
			target:   target{host: "github.com", path: "o/r/x"},
			want:     want{error: errorContains("a GitHub target is")},
		},
		{
			name:     "gitlab",
			provider: providerGitLab,
			target:   target{host: "code.corp.io", path: "g/p"},
			want:     want{error: assert.NoError, analyzer: &gitlab.Analyzer{}},
		},
		{
			name:     "gitlab path too short",
			provider: providerGitLab,
			target:   target{host: "gitlab.com", path: "p"},
			want:     want{error: errorContains("a GitLab target is")},
		},
	}
	covered := map[string]bool{}
	for _, tt := range tests {
		covered[tt.provider] = true
	}
	for provider := range factories {
		require.True(t, covered[provider], "no row for %s", provider)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := factories[tt.provider](&analyzeCommand{log: new(zerolog.Nop()), target: tt.target}, config.Default())
			tt.want.error(t, err)
			if tt.want.analyzer == nil {
				assert.Nil(t, got)
				return
			}
			assert.IsType(t, tt.want.analyzer, got)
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
