package gitlab

import (
	"bytes"
	"cmp"
	"fmt"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestNewAnalyzer(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer *Analyzer
	}
	tests := []struct {
		name   string
		host   string
		path   string
		config func(c *configgitlab.Gitlab)
		only   []string
		skip   []string
		want   want
	}{
		{
			name: "namespace/project, with the flags",
			path: "g/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", ref: "main"},
				controls: controls(configgitlab.Default()),
			}},
		},
		{
			name: "subgroup",
			path: "g/s/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/s/p", ref: "main"},
				controls: controls(configgitlab.Default()),
			}},
		},
		{
			name: "self-managed host",
			host: "gitlab.example.com",
			path: "g/p",
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.example.com", host: "gitlab.example.com", path: "g/p", ref: "main"},
				controls: controls(configgitlab.Default()),
			}},
		},
		{
			name: "control skipped",
			path: "g/p",
			skip: []string{"container"},
			want: want{error: assert.NoError, analyzer: &Analyzer{
				log:      zerolog.Nop(),
				client:   &Client{log: zerolog.Nop(), URL: "https://gitlab.com", host: "gitlab.com", path: "g/p", ref: "main"},
				controls: []policy.Control{},
			}},
		},
		{
			name:   "control turned off in the configuration",
			path:   "g/p",
			config: func(c *configgitlab.Gitlab) { c.Container.Enabled = false },
			only:   []string{"container"},
			want:   want{error: errorContains("controls turned off in the configuration: container")},
		},
		{
			name: "project without a namespace",
			path: "p",
			want: want{error: errorContains(`a GitLab target is group/project, with any subgroups (got "p" on gitlab.com)`)},
		},
		{
			name: "browser url with /-/",
			path: "g/p/-/tree/main",
			want: want{error: errorContains(`a GitLab target is group/project, with any subgroups (got "g/p/-/tree/main" on gitlab.com)`)},
		},
		{
			name: "unknown control",
			path: "g/p",
			only: []string{"bogus", "container"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "unknown skipped control",
			path: "g/p",
			skip: []string{"bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := configgitlab.Default()
			if tt.config != nil {
				tt.config(cfg)
			}
			got, err := NewAnalyzer(zerolog.Nop(), cfg, cmp.Or(tt.host, "gitlab.com"), tt.path, "main", tt.only, tt.skip)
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
		ref      string
		logs     string
	}
	tests := []struct {
		name string
		ci   *string
		ref  string
		want want
	}{
		{
			name: "findings, problems logged",
			ci:   new("build:\n  image: node:22\nbad: 1\n"),
			ref:  "issue-103",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:2:container"},
				ref:      "issue-103",
				logs:     "bad",
			},
		},
		{
			name: "no finding",
			ci:   new("build:\n  image: node@sha256:0\n"),
			want: want{error: assert.NoError, ref: "main"},
		},
		{name: "fetch fails", want: want{error: errorContains("project g/p not found")}},
		{
			name: "invalid CI file",
			ci:   new("a: [\n"),
			want: want{error: errorContains("parse .gitlab-ci.yml"), ref: "main"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var routes map[string]route
			if tt.ci != nil {
				routes = projectRoutes(tt.ref, tt.ci)
			}
			srv, got := server(t, routes)
			a := &Analyzer{
				log:      zerolog.New(&logs),
				client:   &Client{URL: srv.URL, Token: "t", HTTP: srv.Client(), host: "gitlab.com", path: "g/p", ref: tt.ref},
				controls: controls(configgitlab.Default()),
			}
			findings, err := a.Run(t.Context())
			tt.want.error(t, err)
			var found []string
			for _, f := range findings {
				found = append(found, fmt.Sprintf("%s:%d:%s", f.Code, f.Line, f.Control))
			}
			assert.Equal(t, tt.want.findings, found)
			if tt.want.ref != "" {
				assert.Contains(t, got.get(), commitPath(tt.want.ref), "requests")
			}
			assert.Contains(t, logs.String(), tt.want.logs)
		})
	}
}
