package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestDependency(t *testing.T) {
	t.Parallel()
	const (
		file     = model.WorkflowsDir + "/ci.yml"
		workflow = `on: push
jobs:
  a:
    runs-on: ubuntu-latest
    env: {K: "${{ secrets.K }}"}
    steps:
      - uses: acme/x@v1
      - uses: acme/x@v1
        if: false
  b:
    uses: acme/x/.github/workflows/b.yml@v1
    secrets: inherit
  c:
    runs-on: ubuntu-latest
    env: {K: "${{ secrets.K }}"}
    steps:
      - run: make
        if: false
    container:
      image: node
`
	)
	at := func(check, job string, line int) finding.Finding {
		return finding.Finding{Control: "workflow.uses", Check: check, File: file, Line: line, Job: job, Refs: []string{"acme/x@v1"}}
	}
	advised := at("known_cves", "a", 7)
	advised.Advisories = []string{"GHSA-1"}
	image := at("forbidden_tags", "c", 20)
	image.Control = "workflow.container"
	installs := at("mutable_remote_code", "a", 7)
	installs.Missing = "rustup"
	type want struct {
		paths []string
	}
	tests := []struct {
		name       string
		repository string
		finding    finding.Finding
		categories map[string][]string
		states     []model.WorkflowState
		want       want
	}{
		{name: "an action that isn't pinned", finding: at("pinned_by_sha", "a", 7), want: want{[]string{"C If `acme/x@v1` is compromised, it can use K"}}},
		{name: "an action of the same owner", repository: "github.com/Acme/app", finding: at("pinned_by_sha", "a", 7)},
		{name: "a step that never runs", finding: at("pinned_by_sha", "a", 8)},
		{name: "a container after a step that never runs", finding: image, want: want{[]string{"C If `acme/x@v1` is compromised, it can use K"}}},
		{name: "a workflow turned off", finding: at("pinned_by_sha", "a", 7), states: []model.WorkflowState{{Path: file, State: "disabled_manually"}}},
		{name: "a workflow that isn't read, with every secret", finding: at("pinned_by_sha", "b", 11), want: want{[]string{"C If `acme/x@v1` is compromised, it can use every secret of the repository"}}},
		{name: "a flaw", finding: advised, categories: map[string][]string{"GHSA-1": {"CWE-74"}}, want: want{[]string{"D `acme/x@v1` has a known vulnerability and can use K"}}},
		{name: "a malicious version", finding: advised, categories: map[string][]string{"GHSA-1": {"CWE-506"}}, want: want{[]string{"E `acme/x@v1` is known to be malicious and can use K"}}},
		{name: "a download the runner doesn't need", finding: installs},
		{name: "a finding of another check", finding: at("archived", "a", 7)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse(file, []byte(workflow))
			require.NoError(t, err)
			doc := &document.Document{Repository: tt.repository, Workflows: []*model.Workflow{w}, WorkflowStates: tt.states, ImportData: document.ImportData{Categories: tt.categories}}
			paths, err := dependency(t.Context(), doc, []finding.Finding{tt.finding})
			require.NoError(t, err)
			var got []string
			for _, p := range paths {
				got = append(got, string(p.Grade)+" "+p.Title)
			}
			assert.Equal(t, tt.want, want{paths: got})
		})
	}
}
