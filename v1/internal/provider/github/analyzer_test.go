package github

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/policy"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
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
		config func(c *configgithub.Github)
		only   []string
		skip   []string
		want   want
	}{
		{
			name: "owner/repo, with the flags",
			path: "o/r",
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), source: &Client{log: zerolog.Nop(), host: "github.com", owner: "o", repo: "r", ref: "main"}, controls: controls(configgithub.Default())}},
		},
		{
			name: "GHES host",
			host: "ghes.corp.io",
			path: "o/r",
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), source: &Client{log: zerolog.Nop(), host: "ghes.corp.io", owner: "o", repo: "r", ref: "main"}, controls: controls(configgithub.Default())}},
		},
		{
			name: "control skipped",
			path: "o/r",
			skip: []string{"container"},
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), source: &Client{log: zerolog.Nop(), host: "github.com", owner: "o", repo: "r", ref: "main"}, controls: []policy.Control{}}},
		},
		{
			name:   "control turned off in the configuration",
			path:   "o/r",
			config: func(c *configgithub.Github) { c.Container.Enabled = false },
			only:   []string{"container"},
			want:   want{error: errorContains("controls turned off in the configuration: container")},
		},
		{name: "owner alone", path: "o", want: want{error: errorContains(`a GitHub target is owner/repo (got "o" on github.com)`)}},
		{name: "path too long", path: "o/r/x", want: want{error: errorContains(`a GitHub target is owner/repo (got "o/r/x" on github.com)`)}},
		{
			name: "host in the path",
			path: "ghes.corp.io/o/r",
			want: want{error: errorContains(`a GitHub target on another host is a URL: write "https://ghes.corp.io/o/r"`)},
		},
		{
			name: "browser URL of a branch",
			path: "o/r/tree/main",
			want: want{error: errorContains(`a GitHub target is owner/repo (got "o/r/tree/main" on github.com)`)},
		},
		{name: "empty repo", path: "o/", want: want{error: errorContains("a GitHub target is")}},
		{
			name: "unknown control",
			path: "o/r",
			only: []string{"bogus", "container"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
		{
			name: "unknown skipped control",
			path: "o/r",
			skip: []string{"bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := configgithub.Default()
			if tt.config != nil {
				tt.config(cfg)
			}
			got, err := NewAnalyzer(zerolog.Nop(), cfg, cmp.Or(tt.host, "github.com"), tt.path, "main", tt.only, tt.skip)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.analyzer, got)
		})
	}
}

func TestNewStaticAnalyzer(t *testing.T) {
	t.Parallel()
	type want struct {
		error    assert.ErrorAssertionFunc
		analyzer *Analyzer
	}
	tests := []struct {
		name string
		skip []string
		want want
	}{
		{
			name: "every control",
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), source: &Disk{root: "/clone"}, controls: controls(configgithub.Default())}},
		},
		{
			name: "control skipped",
			skip: []string{"container"},
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), source: &Disk{root: "/clone"}, controls: []policy.Control{}}},
		},
		{
			name: "unknown skipped control",
			skip: []string{"bogus"},
			want: want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NewStaticAnalyzer(zerolog.Nop(), configgithub.Default(), "/clone", nil, tt.skip)
			tt.want.error(t, err)
			assert.Equal(t, tt.want.analyzer, got)
		})
	}
}

func workflowsAnswer(t *testing.T, files map[string]string) string {
	t.Helper()
	if files == nil {
		return `{"repository": null}`
	}
	type object struct {
		Text string `json:"text"`
	}
	type entry struct {
		Name   string `json:"name"`
		Type   string `json:"type"`
		Object object `json:"object"`
	}
	var entries []entry
	for p, c := range files {
		entries = append(entries, entry{Name: path.Base(p), Type: "blob", Object: object{Text: c}})
	}
	data, err := json.Marshal(map[string]any{"repository": map[string]any{
		"commit":    map[string]string{"oid": "abc"},
		"workflows": map[string]any{"entries": entries},
	}})
	require.NoError(t, err)
	return string(data)
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	const head = "abc abc:.github/workflows"
	type want struct {
		error    assert.ErrorAssertionFunc
		findings []string
		refs     string
		logs     string
	}
	tests := []struct {
		name string
		repo map[string]string
		ref  string
		want want
	}{
		{
			name: "findings, problems logged",
			repo: map[string]string{".github/workflows/ci.yml": "jobs:\n  build:\n    container: node:22\n  bad: 1\n"},
			ref:  "issue-103",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:3:container"},
				refs:     head,
				logs:     "job bad is a mapping",
			},
		},
		{
			name: "no finding",
			repo: map[string]string{".github/workflows/ci.yml": "jobs:\n  build:\n    container: node@sha256:0\n"},
			want: want{error: assert.NoError, refs: head},
		},
		{
			name: "fetch fails",
			want: want{error: errorContains("repository o/r not found"), refs: " "},
		},
		{
			name: "invalid workflow logged, the others analyzed",
			repo: map[string]string{
				".github/workflows/broken.yml": "jobs: [\n",
				".github/workflows/ci.yml":     "jobs:\n  build:\n    container: node:22\n",
			},
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:3:container"},
				refs:     head,
				logs:     "parse .github/workflows/broken.yml",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			var routes map[string]route
			if tt.repo != nil {
				routes = resolveRoutes(tt.ref, "abc")
			}
			srv, got := server(t, workflowsAnswer(t, tt.repo), routes)
			a := &Analyzer{
				log:      zerolog.New(&logs),
				source:   testClient(srv, got, "", "o", "r", tt.ref),
				controls: controls(configgithub.Default()),
			}
			findings, err := a.Run(t.Context())
			tt.want.error(t, err)
			var found []string
			for _, f := range findings {
				found = append(found, fmt.Sprintf("%s:%d:%s", f.Code, f.Line, f.Control))
			}
			assert.Equal(t, tt.want.findings, found)
			assert.Equal(t, tt.want.refs, got.refs, "variables of the query")
			assert.Contains(t, logs.String(), tt.want.logs)
		})
	}
}
