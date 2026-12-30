package github

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/check/checktest"
	"github.com/getplumber/plumber/v1/internal/config"
	configgithub "github.com/getplumber/plumber/v1/internal/config/github"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type forge string

func (f forge) String() string                           { return "example.com/" + string(f) }
func (f forge) Name() string                             { return string(f) }
func (forge) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }
func (forge) Close() error                               { return nil }

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(config.Default().Github, nil)
	assert.Equal(t, "github", a.Name())
	assert.Equal(t, "github", a.Provider())
	assert.Equal(t, []string{"/.github/workflows/", "/action.yml", "/action.yaml"}, a.Markers())
	assert.Empty(t, a.Flags())
	assert.Equal(t, checktest.Describe(controls(config.Default().Github, nil)), checktest.Describe(a.Controls()))
}

func TestAnalyzerMarkers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files fstest.MapFS
		want  bool
	}{
		{name: "workflows", files: fstest.MapFS{".github/workflows/ci.yml": {}}, want: true},
		{name: "an action", files: fstest.MapFS{"action.yaml": {}}, want: true},
		{name: "no workflows", files: fstest.MapFS{".gitlab-ci.yml": {}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, analyzer.Found(tt.files, Analyzer{}.Markers()...))
		})
	}
}

func containerOnly() *configgithub.Github {
	settings := config.Default().Github
	w := &settings.Workflow
	w.Run.ScriptInjection.Enabled, w.Run.EnvInjection.Enabled = false, false
	w.Triggers.Enabled, w.Permissions.Enabled, w.Syntax.Enabled = false, false, false
	settings.Repository.Protection.Enabled = false
	return settings
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		findings []string
		logs     []string
	}
	tests := []struct {
		name     string
		files    fstest.MapFS
		provider forge
		want     want
	}{
		{
			name:     "findings, problems logged",
			files:    fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs:\n  build:\n    container: node:22\n  bad: 1\n")}},
			provider: "github",
			want: want{
				error:    assert.NoError,
				findings: []string{"GH-WORKFLOW-CONTAINER-2:3:workflow.container"},
				logs:     []string{"job bad is a mapping"},
			},
		},
		{
			name:     "no finding",
			files:    fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs:\n  build:\n    container: node@sha256:0\n")}},
			provider: "github",
			want:     want{error: assert.NoError},
		},
		{
			name:  "offline says what it doesn't read",
			files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs:\n  build:\n    container: node:22\n    steps:\n      - uses: acme/a@v1\n")}},
			want: want{
				error:    assert.NoError,
				findings: []string{"GH-WORKFLOW-CONTAINER-2:3:workflow.container", "GH-WORKFLOW-USES-3:5:workflow.uses", "GH-WORKFLOW-USES-7:5:workflow.uses"},
				logs:     []string{"github: offline, 1 import from another repository isn't read"},
			},
		},
		{
			name:     "workflows unreadable",
			files:    fstest.MapFS{".github/workflows": {Data: []byte("x")}},
			provider: "github",
			want:     want{error: errorContains("read .github/workflows")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			in := analyzer.Input{Log: zerolog.New(&logs), Files: tt.files}
			if tt.provider != "" {
				in.Provider = tt.provider
			}
			got, err := New(containerOnly(), nil).Run(t.Context(), in, controls(containerOnly(), nil))
			tt.want.error(t, err)
			var found []string
			for _, f := range got.Findings {
				found = append(found, fmt.Sprintf("%s:%d:%s", f.Code, f.Line, f.Control))
			}
			assert.Equal(t, tt.want.findings, found)
			for _, l := range tt.want.logs {
				assert.Contains(t, logs.String(), l)
			}
			if tt.provider != "" {
				require.NotContains(t, logs.String(), "offline")
			}
		})
	}
}

func TestAnalyzerRunEnvironment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		environment map[string]string
	}{
		{name: "a check reads the environment from its document", environment: map[string]string{"CI": "true"}},
		{name: "no environment"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got map[string]string
			read := check.New("forbidden_tags", "github.workflow.container.forbidden_tags", setting.Toggle{Enabled: true}, func(doc *document.Document) (any, error) {
				got = doc.Environment
				return image.ForbiddenTagsInput(nil, setting.ForbiddenTags{}), nil
			})
			in := analyzer.Input{Log: zerolog.Nop(), Files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs: {}\n")}}, Environment: tt.environment}
			_, err := New(config.Default().Github, nil).Run(t.Context(), in, []check.Control{{Name: "container", Checks: []check.Check{read}}})
			require.NoError(t, err)
			assert.Equal(t, tt.environment, got)
		})
	}
}

func TestAnalyzerRunDegraded(t *testing.T) {
	t.Parallel()
	type want struct {
		degraded []report.Degradation
	}
	checkout := func(ref string) string {
		return "jobs:\n  a:\n    steps:\n      - uses: actions/checkout@v6\n        with: {ref: \"" + ref + "\"}\n"
	}
	tests := []struct {
		name     string
		workflow string
		want     want
	}{
		{name: "a ref followed to the end", workflow: checkout("${{ github.sha }}")},
		{
			name: "a ref that reaches a limit", workflow: checkout("${{ " + strings.Repeat("(", 100) + " }}"),
			want: want{degraded: []report.Degradation{{
				Subject: "the ref of the checkout at .github/workflows/ci.yml:4", Reason: "an expression is nested more than 64 levels deep",
			}}},
		},
		{
			name: "a workflow over the limit", workflow: "x: &x [" + strings.Repeat("a, ", 200000) + "]\ny: *x\n",
			want: want{degraded: []report.Degradation{{Subject: ".github/workflows/ci.yml", Reason: "line 2: " + yamldoc.ErrTooManyCopies.Error()}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := analyzer.Input{Log: zerolog.Nop(), Files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte(tt.workflow)}}, Degraded: &analyzer.Degraded{}}
			settings := config.Default().Github
			settings.Repository.Protection.Enabled = false
			_, err := New(settings, nil).Run(t.Context(), in, controls(settings, nil))
			require.NoError(t, err)
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
		})
	}
}

func TestAnalyzerRunImports(t *testing.T) {
	t.Parallel()
	type want struct {
		message string
	}
	tests := []struct {
		name  string
		files fstest.MapFS
		want  want
	}{
		{
			name: "a finding in an import names the chain from the workflow",
			files: fstest.MapFS{
				".github/workflows/ci.yml": {Data: []byte(ciWorkflow("./ci"))},
				"ci/action.yml":            {Data: []byte("runs:\n  using: docker\n  image: docker://alpine:3\n")},
			},
			want: want{message: "The action uses image `alpine:3` without a digest. Imported through `.github/workflows/ci.yml` > `./ci`."},
		},
		{
			name:  "a finding in a workflow has no chain",
			files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte(ciWorkflow("docker://alpine:3"))}},
			want:  want{message: "Job `build` uses image `alpine:3` without a digest."},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := analyzer.Input{Log: zerolog.Nop(), Files: tt.files}
			got, err := New(containerOnly(), nil).Run(t.Context(), in, controls(containerOnly(), nil))
			require.NoError(t, err)
			require.Len(t, got.Findings, 1)
			assert.Equal(t, tt.want.message, got.Findings[0].Message)
		})
	}
}

type namedProvider struct {
	provider.Provider
}

func (namedProvider) String() string { return "ghes.corp.io/acme/app" }

func TestRepository(t *testing.T) {
	t.Parallel()
	environment := map[string]string{"GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/here"}
	type want struct {
		repository string
	}
	tests := []struct {
		name string
		in   analyzer.Input
		want want
	}{
		{name: "the target", in: analyzer.Input{Provider: namedProvider{}, Environment: environment}, want: want{repository: "ghes.corp.io/acme/app"}},
		{name: "offline in a workflow", in: analyzer.Input{Environment: environment}, want: want{repository: "github.com/acme/here"}},
		{name: "offline elsewhere", want: want{repository: "/"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.repository, repository(tt.in))
		})
	}
}
