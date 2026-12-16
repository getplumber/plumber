package ci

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
	assert.Equal(t, "gitlab-ci", a.Name())
	assert.Equal(t, "gitlab", a.Block())
	assert.Equal(t, []string{"/.gitlab-ci.yml"}, a.Paths())
	assert.Equal(t, controls(config.Default().Gitlab), a.Controls(config.Default()))
}

func TestAnalyzerApplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   analyzer.Input
		want bool
	}{
		{name: "offline, CI file", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}, want: true},
		{name: "offline, no CI file", in: analyzer.Input{Files: fstest.MapFS{".github/workflows/ci.yml": {}}}},
		{name: "GitLab", in: analyzer.Input{Provider: forge("gitlab")}, want: true},
		{name: "GitHub", in: analyzer.Input{Provider: forge("github")}},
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
		files    fs.FS
		provider forge
		want     want
	}{
		{
			name:     "findings, problems logged",
			files:    fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: node:22\ntest: [x]\n")}},
			provider: "gitlab",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:2:container"},
				logs:     []string{".gitlab-ci.yml: line 3"},
			},
		},
		{
			name:     "no finding",
			files:    fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: node@sha256:0\n")}},
			provider: "gitlab",
			want:     want{error: assert.NoError},
		},
		{
			name:  "offline says what it doesn't read",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: node:22\n")}},
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:2:container"},
				logs:     []string{"gitlab-ci: offline, the includes and components of .gitlab-ci.yml aren't read"},
			},
		},
		{
			name:     "CI file unreadable",
			files:    unreadable{},
			provider: "gitlab",
			want:     want{error: errorContains("read .gitlab-ci.yml")},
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
			findings, err := Analyzer{}.Run(t.Context(), in, controls(config.Default().Gitlab))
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
