package github

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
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
		config   func(c *configgithub.Github)
		controls []string
		want     want
	}{
		{
			name: "owner/repo, with the flags",
			path: "o/r",
			want: want{error: assert.NoError, analyzer: &Analyzer{log: zerolog.Nop(), client: &Client{log: zerolog.Nop(), owner: "o", repo: "r", branch: "main"}, controls: controls(configgithub.Default())}},
		},
		{
			name:     "control turned off in the configuration",
			path:     "o/r",
			config:   func(c *configgithub.Github) { c.Container.Enabled = false },
			controls: []string{"container"},
			want:     want{error: errorContains("controls turned off in the configuration: container")},
		},
		{name: "owner alone", path: "o", want: want{error: errorContains(`a GitHub target is github.com/owner/repo (got "github.com/o")`)}},
		{name: "path too long", path: "o/r/x", want: want{error: errorContains(`a GitHub target is github.com/owner/repo (got "github.com/o/r/x")`)}},
		{name: "empty repo", path: "o/", want: want{error: errorContains("a GitHub target is")}},
		{
			name:     "unknown control",
			path:     "o/r",
			controls: []string{"bogus", "container"},
			want:     want{error: errorContains("unknown control names: bogus (valid: container)")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := configgithub.Default()
			if tt.config != nil {
				tt.config(cfg)
			}
			got, err := NewAnalyzer(zerolog.Nop(), cfg, tt.path, "main", tt.controls)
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
	const head = "HEAD HEAD:.github/workflows"
	type want struct {
		error    assert.ErrorAssertionFunc
		findings []string
		refs     string
		logs     string
	}
	tests := []struct {
		name   string
		repo   map[string]string
		branch string
		want   want
	}{
		{
			name:   "findings, problems logged",
			repo:   map[string]string{".github/workflows/ci.yml": "jobs:\n  build:\n    container: node:22\n  bad: 1\n"},
			branch: "issue-103",
			want: want{
				error:    assert.NoError,
				findings: []string{"ISSUE-103:3:container"},
				refs:     "refs/heads/issue-103 refs/heads/issue-103:.github/workflows",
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
			want: want{error: errorContains("repository o/r not found"), refs: head},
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
			srv, got := server(t, workflowsAnswer(t, tt.repo), nil)
			a := &Analyzer{
				log:      zerolog.New(&logs),
				client:   testClient(srv, "o", "r", tt.branch),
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
