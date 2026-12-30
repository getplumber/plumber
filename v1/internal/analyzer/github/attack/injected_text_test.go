package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestInjectedText(t *testing.T) {
	t.Parallel()
	const file = model.WorkflowsDir + "/ci.yml"
	found := func(line int, job string, refs ...string) finding.Finding {
		return finding.Finding{Code: "GH-WORKFLOW-RUN-1", Control: "workflow.run", Check: "script_injection", File: file, Line: line, Job: job, Refs: refs}
	}
	under := func(f finding.Finding, condition string) finding.Finding {
		f.Conditions = []string{condition}
		return f
	}
	type want struct {
		grades []string
	}
	tests := []struct {
		name     string
		yaml     string
		findings []finding.Finding
		want     want
	}{
		{
			name:     "an issue",
			yaml:     "on: issues\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(6, "a", "github.event.issue.title")},
			want:     want{grades: []string{"E"}},
		},
		{
			name:     "another job",
			yaml:     "on: issues\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(6, "b", "github.event.issue.title")},
		},
		{
			name:     "a step for another event",
			yaml:     "on: [issues, push]\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n        if: github.event_name == 'push'\n",
			findings: []finding.Finding{found(6, "a", "github.event.issue.title")},
		},
		{
			name:     "a run that follows a pull request",
			yaml:     "name: CI\non:\n  pull_request:\n  workflow_run: {workflows: [CI]}\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(9, "a", "github.event.workflow_run.head_branch")},
			want:     want{grades: []string{"D"}},
		},
		{
			name:     "a condition about forks, for an issue",
			yaml:     "on: [issues, pull_request_target]\njobs:\n  a:\n    if: ${{ !github.event.pull_request.head.repo.fork }}\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(7, "a", "github.event.issue.title")}, want: want{grades: []string{"E"}},
		},
		{
			name:     "a condition always true for an issue",
			yaml:     "on: [issues, pull_request_target]\njobs:\n  a:\n    if: github.event_name != 'pull_request_target' || github.event.label.name == 'safe'\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(7, "a", "github.event.issue.title")}, want: want{grades: []string{"E"}},
		},
		{
			name:     "after a pull_request_target only",
			yaml:     "name: CI\non:\n  pull_request_target:\n  workflow_run: {workflows: [CI]}\njobs:\n  a:\n    if: github.event.workflow_run.event == 'pull_request_target'\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(10, "a", "github.event.workflow_run.head_branch")}, want: want{grades: []string{"E"}},
		},
		{
			name:     "after an issue",
			yaml:     "name: CI\non:\n  issues:\n  workflow_run: {workflows: [CI]}\njobs:\n  a:\n    if: github.event_name == 'workflow_run'\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{found(10, "a", "github.event.workflow_run.display_title")}, want: want{grades: []string{"E"}},
		},
		{
			name:     "the text comes from a step for members",
			yaml:     "on: issues\njobs:\n  a:\n    if: always()\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{under(found(7, "a", "github.event.issue.title"), "github.event.issue.author_association == 'MEMBER'")}, want: want{grades: []string{"D"}},
		},
		{
			name:     "a finding of another control",
			yaml:     "on: issues\njobs:\n  a:\n    env: {K: \"${{ secrets.K }}\"}\n    steps:\n      - run: x\n",
			findings: []finding.Finding{{Control: "workflow.triggers", Check: "untrusted_checkout", File: file, Line: 6, Job: "a", Refs: []string{"github.event.issue.title"}}},
		},
		{name: "a finding about something else", yaml: "on: issues\n", findings: []finding.Finding{found(1, "a")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse(file, []byte(tt.yaml))
			require.NoError(t, err)
			paths, err := injectedText(t.Context(), &document.Document{Workflows: []*model.Workflow{w}}, tt.findings)
			require.NoError(t, err)
			var grades []string
			for _, p := range paths {
				grades = append(grades, string(p.Grade))
			}
			assert.Equal(t, tt.want.grades, grades)
		})
	}
}
