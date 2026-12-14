package gitlab

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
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
		config   func(c *configgitlab.Gitlab)
		controls []string
		want     want
	}{
		{
			name: "namespace/project, with the flags",
			path: "g/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", branch: "main"},
				controls: controls(configgitlab.Default()),
			}},
		},
		{
			name: "subgroup",
			path: "g/s/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/s/p", branch: "main"},
				controls: controls(configgitlab.Default()),
			}},
		},
		{
			name:     "control turned off in the configuration",
			path:     "g/p",
			config:   func(c *configgitlab.Gitlab) { c.Container.Enabled = false },
			controls: []string{"container"},
			want:     want{error: errorContains("controls turned off in the configuration: container")},
		},
		{
			name: "project without a namespace",
			path: "p",
			want: want{error: errorContains(`a GitLab target is <host>/<namespace>/<project> (got "gitlab.com/p")`)},
		},
		{
			name:     "unknown control",
			path:     "g/p",
			controls: []string{"bogus", "container"},
			want:     want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := configgitlab.Default()
			if tt.config != nil {
				tt.config(cfg)
			}
			got, err := NewAnalyzer(zerolog.Nop(), cfg, "gitlab.com", tt.path, "main", tt.controls)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.analyzer, got)
		})
	}
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		findings []string
		branch   string
		logs     string
	}
	tests := []struct {
		name   string
		ci     *string
		branch string
		want   want
	}{
		{
			name:   "findings, problems logged",
			ci:     new("build:\n  image: node:22\nbad: 1\n"),
			branch: "issue-103",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:2:container"},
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
				controls: controls(configgitlab.Default()),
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
