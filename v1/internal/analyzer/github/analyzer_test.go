package github

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/pkg/config"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type forge string

func (f forge) String() string                           { return "example.com/" + string(f) }
func (f forge) Name() string                             { return string(f) }
func (forge) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }
func (forge) Close() error                               { return nil }

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(config.Default().Github)
	assert.Equal(t, "github", a.Name())
	assert.Equal(t, "github", a.Provider())
	assert.Equal(t, []string{"/.github/workflows/"}, a.Markers())
	assert.Empty(t, a.Flags())
	assert.Equal(t, describe(controls(config.Default().Github)), describe(a.Controls()))
}

func TestAnalyzerMarkers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files fstest.MapFS
		want  bool
	}{
		{name: "workflows", files: fstest.MapFS{".github/workflows/ci.yml": {}}, want: true},
		{name: "no workflows", files: fstest.MapFS{".gitlab-ci.yml": {}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, analyzer.Found(tt.files, Analyzer{}.Markers()...))
		})
	}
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
				findings: []string{"ISSUE-103:3:container"},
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
			files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs:\n  build:\n    container: node:22\n")}},
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:3:container"},
				logs:     []string{"github: offline, imported actions and reusable workflows aren't read"},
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
			findings, err := New(config.Default().Github).Run(t.Context(), in, controls(config.Default().Github))
			tt.want.error(t, err)
			var found []string
			for _, f := range findings {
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
			read := check.New("forbidden_tags", "github.container.forbidden_tags", control.Toggle{Enabled: true}, func(doc *document.Document) (any, error) {
				got = doc.Environment
				return container.ForbiddenTagsInput(nil, container.ForbiddenTagsSettings{}), nil
			})
			in := analyzer.Input{Log: zerolog.Nop(), Files: fstest.MapFS{".github/workflows/ci.yml": {Data: []byte("jobs: {}\n")}}, Environment: tt.environment}
			_, err := New(config.Default().Github).Run(t.Context(), in, []check.Control{{Name: "container", Checks: []check.Check{read}}})
			require.NoError(t, err)
			assert.Equal(t, tt.environment, got)
		})
	}
}
