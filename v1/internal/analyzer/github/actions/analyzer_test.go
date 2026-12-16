package actions

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := Analyzer{}
	assert.Equal(t, "github-actions", a.Name())
	assert.Equal(t, "github", a.Block())
	assert.Equal(t, []string{"/.github/workflows/*"}, a.Paths())
	assert.Equal(t, controls(config.Default().Github), a.Controls(config.Default()))
}

func TestAnalyzerApplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   analyzer.Input
		want bool
	}{
		{name: "offline, workflows", in: analyzer.Input{Files: fstest.MapFS{".github/workflows/ci.yml": {}}}, want: true},
		{name: "offline, no workflows", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}},
		{name: "GitHub", in: analyzer.Input{Provider: forge("github")}, want: true},
		{name: "GitLab", in: analyzer.Input{Provider: forge("gitlab")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Analyzer{}.Applies(tt.in))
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
				logs:     []string{"github-actions: offline, imported actions and reusable workflows aren't read"},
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
			findings, err := Analyzer{}.Run(t.Context(), in, controls(config.Default().Github))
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
