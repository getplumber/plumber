package attack

import (
	"cmp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestUntrustedCode(t *testing.T) {
	t.Parallel()
	const (
		file = model.WorkflowsDir + "/ci.yml"
		head = "github.event.pull_request.head.sha"
		job  = `on: pull_request_target
jobs:
  a:
    env: {K: "${{ secrets.K }}"}
    environment: ${{ github.event_name == 'pull_request_target' && 'Gate' || '' }}
    steps:
      - uses: actions/checkout@v4
        with: {ref: "${{ github.event.pull_request.head.sha }}"}
      - run: make
`
		follower = "on: {workflow_run: {workflows: [ci]}}\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n" +
			"      - uses: actions/checkout@v4\n        with: {ref: \"${{ github.event.workflow_run.head_sha }}\"}\n      - run: make\n"
	)
	followed := []finding.Finding{{Code: "GH-WORKFLOW-TRIGGERS-3", Control: "workflow.triggers", Check: "untrusted_checkout", File: file, Line: 6, Job: "a", Refs: []string{"github.event.workflow_run.head_sha"}}}
	found := []finding.Finding{{Code: "GH-WORKFLOW-TRIGGERS-3", Control: "workflow.triggers", Check: "untrusted_checkout", File: file, Line: 7, Job: "a", Refs: []string{head}}}
	checkout := func(inputs map[string]model.Input) []*model.Action {
		return []*model.Action{{Inputs: inputs, Plumber: model.File{Reference: model.Reference{Owner: "actions", Repo: "checkout", Ref: "v4"}}}}
	}
	open, reviewed := []model.Environment{}, []model.Environment{{Name: "gate", ProtectionRules: []model.ProtectionRule{{Type: "required_reviewers"}}}}
	type want struct {
		grades []string
	}
	tests := []struct {
		name         string
		workflow     string
		findings     []finding.Finding
		actions      []*model.Action
		environments []model.Environment
		states       []model.WorkflowState
		want         want
	}{
		{name: "nothing stops it", findings: found, actions: checkout(nil), environments: open, want: want{grades: []string{"E"}}},
		{name: "a reviewer", findings: found, actions: checkout(nil), environments: reviewed, want: want{grades: []string{"D"}}},
		{name: "the environments aren't read", findings: found, actions: checkout(nil), want: want{grades: []string{"D"}}},
		{name: "the checkout isn't read", findings: found, environments: open, want: want{grades: []string{"D"}}},
		{name: "the checkout refuses", findings: found, actions: checkout(map[string]model.Input{allowUnsafe: {}}), environments: open},
		{name: "the workflow is disabled", findings: found, actions: checkout(nil), environments: open, states: []model.WorkflowState{{Path: file, State: "disabled_manually"}}},
		{name: "another workflow is disabled", findings: found, actions: checkout(nil), environments: open, states: []model.WorkflowState{{Path: "x", State: "disabled_manually"}}, want: want{grades: []string{"E"}}},
		{name: "a workflow that follows a disabled one", workflow: follower, findings: followed, actions: checkout(nil), states: []model.WorkflowState{{Path: "ci", State: "disabled_manually"}}},
		{name: "a workflow that follows another", workflow: follower, findings: followed, actions: checkout(nil), want: want{grades: []string{"D"}}},
		{name: "no step at the line", findings: []finding.Finding{{Control: "workflow.triggers", Check: "untrusted_checkout", File: file, Line: 1, Job: "a", Refs: []string{head}}}},
		{name: "no finding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse(file, []byte(cmp.Or(tt.workflow, job)))
			require.NoError(t, err)
			doc := &document.Document{
				Workflows: []*model.Workflow{w, {Name: "ci", On: model.On{"pull_request": {}}, Plumber: model.File{Path: "ci"}}}, Imports: document.Imports{Actions: tt.actions},
				Environments: tt.environments, WorkflowStates: tt.states,
			}
			paths, err := untrustedCode(t.Context(), doc, tt.findings)
			require.NoError(t, err)
			var grades []string
			for _, p := range paths {
				grades = append(grades, string(p.Grade))
			}
			assert.Equal(t, tt.want.grades, grades)
		})
	}
}
