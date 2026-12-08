package gitlab

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	schemagitlab "github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

func TestNewAnalyzer(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer *Analyzer
	}
	tests := []struct {
		name     string
		path     string
		controls []string
		want     want
	}{
		{
			name: "namespace/project, with the flags",
			path: "g/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", branch: "main"},
				controls: controls(schemagitlab.Default()),
			}},
		},
		{
			name: "subgroup",
			path: "g/s/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/s/p", branch: "main"},
				controls: controls(schemagitlab.Default()),
			}},
		},
		{
			name: "project without a namespace",
			path: "p",
			want: want{error: errorContains(`a GitLab target is <host>/<namespace>/<project> (got "gitlab.com/p")`)},
		},
		{
			name:     "unknown control",
			path:     "g/p",
			controls: []string{"bogus", "container.image_must_not_use_forbidden_tags"},
			want:     want{error: errorContains("unknown control names: bogus (valid: container.image_must_not_use_forbidden_tags)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NewAnalyzer(zerolog.Nop(), "gitlab.com", tt.path, "main", tt.controls)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.analyzer, got)
		})
	}
}

// TestAnalyzerRun runs an analysis against a test server of the API.
func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		findings []string // code:line:control of each finding
		branch   string   // the branch asked for; empty when the run stops before it
		logs     string   // a part of the logs
	}
	tests := []struct {
		name   string
		ci     *string // nil for no project
		branch string
		want   want
	}{
		{
			name:   "findings, problems logged",
			ci:     new("build:\n  image: node:22\nbad: 1\n"),
			branch: "issue-103",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:2:container.image_must_not_use_forbidden_tags"},
				branch:   "issue-103",
				logs:     "bad",
			},
		},
		{
			name: "no finding",
			ci:   new("build:\n  image: node@sha256:0\n"),
			want: want{error: assert.NoError, branch: "main"},
		},
		{name: "fetch fails", want: want{error: errorContains("project g/p not found")}},
		{
			name: "invalid CI file",
			ci:   new("a: [\n"),
			want: want{error: errorContains("parse .gitlab-ci.yml"), branch: "main"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var routes map[string]route
			if tt.ci != nil {
				routes = projectRoutes(tt.branch, tt.ci)
			}
			srv, got := server(t, routes)
			a := &Analyzer{
				log:      zerolog.New(&logs),
				client:   &Client{URL: srv.URL, Token: "t", HTTP: srv.Client(), host: "gitlab.com", path: "g/p", branch: tt.branch},
				controls: controls(schemagitlab.Default()),
			}
			findings, err := a.Run(t.Context())
			tt.want.error(t, err)
			var found []string
			for _, f := range findings {
				found = append(found, fmt.Sprintf("%s:%d:%s", f.Code, f.Line, f.Control))
			}
			assert.Equal(t, tt.want.findings, found)
			if tt.want.branch != "" {
				assert.Contains(t, got.get(), branchPath(tt.want.branch), "requests")
			}
			assert.Contains(t, logs.String(), tt.want.logs)
		})
	}
}
