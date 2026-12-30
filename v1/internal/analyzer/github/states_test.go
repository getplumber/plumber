package github

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

func settingsServer(t *testing.T, status int, key string, count int) (in analyzer.Input, asked func() []string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/commits/") {
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"sha": "abc"}))
			return
		}
		paths = append(paths, r.URL.Path+"?"+r.URL.Query().Get("page"))
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		items := make([]map[string]any, min(count, pageSize))
		count -= len(items)
		for i := range items {
			items[i] = map[string]any{"name": "prod", "path": "ci.yml", "state": "active", "protection_rules": []any{map[string]string{"type": "required_reviewers"}}}
		}
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{key: items}))
	}))
	t.Cleanup(srv.Close)
	c, err := providergithub.New(zerolog.Nop(), "github.com", "o/r", "")
	require.NoError(t, err)
	c.Token, c.Transport = "t", toServer{addr: srv.Listener.Addr().String(), rt: srv.Client().Transport}
	return analyzer.Input{Provider: c}, func() []string { return paths }
}

func workflowOn(event, environment string) *document.Document {
	return &document.Document{Workflows: []*model.Workflow{{
		On: model.On{event: {}}, Jobs: []model.Job{{ID: "a", Environment: model.Scalar{Value: environment}}},
	}}}
}

func TestEnvironments(t *testing.T) {
	t.Parallel()
	const path = "/repos/o/r/environments?"
	type want struct {
		count int
		read  bool
		asked []string
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name    string
		doc     *document.Document
		offline bool
		status  int
		count   int
		want    want
	}{
		{name: "one", doc: workflowOn("issues", "prod"), count: 1, want: want{count: 1, read: true, asked: []string{path + "1"}, error: assert.NoError}},
		{name: "none is set", doc: workflowOn("issues", "prod"), want: want{read: true, asked: []string{path + "1"}, error: assert.NoError}},
		{name: "two pages", doc: workflowOn("issues", "prod"), count: pageSize + 1, want: want{count: pageSize + 1, read: true, asked: []string{path + "1", path + "2"}, error: assert.NoError}},
		{name: "too many", doc: workflowOn("issues", "prod"), count: 2 * maxSettingsPages * pageSize, want: want{asked: pagesOf(path), error: assert.Error}},
		{name: "refused", doc: workflowOn("issues", "prod"), status: http.StatusForbidden, want: want{asked: []string{path + "1"}, error: assert.Error}},
		{name: "no job has one", doc: workflowOn("issues", ""), want: want{error: assert.NoError}},
		{name: "a workflow of another repository may have one", doc: &document.Document{Workflows: []*model.Workflow{{
			On: model.On{"issues": {}}, Jobs: []model.Job{{Uses: "acme/ci/.github/workflows/build.yml@v1"}},
		}}}, count: 1, want: want{count: 1, read: true, asked: []string{path + "1"}, error: assert.NoError}},
		{name: "no stranger can start the workflow", doc: workflowOn("push", "prod"), want: want{error: assert.NoError}},
		{name: "offline", doc: workflowOn("issues", "prod"), offline: true, want: want{error: assert.NoError}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, asked := settingsServer(t, tt.status, "environments", tt.count)
			if tt.offline {
				in = analyzer.Input{}
			}
			got, err := environments(t.Context(), in, tt.doc)
			tt.want.error(t, err)
			assert.Len(t, got, tt.want.count)
			assert.Equal(t, tt.want.read, got != nil)
			assert.Equal(t, tt.want.asked, asked())
		})
	}
}

func TestStrangerEvents(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string
		want []string
	}{
		{name: "the events of the policies", file: "../../policy/policies/lib/attack/github/github.rego", want: strangerEvents},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			text, err := os.ReadFile(tt.file)
			require.NoError(t, err)
			var events []string
			for _, found := range regexp.MustCompile(`"(\w+)": {"does"`).FindAllStringSubmatch(string(text), -1) {
				events = append(events, found[1])
			}
			assert.ElementsMatch(t, tt.want, events)
		})
	}
}

func pagesOf(path string) []string {
	var out []string
	for i := range maxSettingsPages {
		out = append(out, fmt.Sprintf("%s%d", path, i+1))
	}
	return out
}

func TestWorkflowStates(t *testing.T) {
	t.Parallel()
	type want struct {
		states []model.WorkflowState
		error  assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		key  string
		want want
	}{
		{name: "one", key: "workflows", want: want{states: []model.WorkflowState{{Path: "ci.yml", State: "active"}}, error: assert.NoError}},
		{name: "an answer without them", key: "other", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, _ := settingsServer(t, 0, tt.key, 1)
			got, err := workflowStates(t.Context(), in, workflowOn("issues", ""))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.states, got)
		})
	}
}
