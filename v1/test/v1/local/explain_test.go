//go:build cli

package local

import "testing"

func TestExplain(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "explain-control", args: []string{"explain", "gitlab.ci.image"}},
		{name: "explain-check", args: []string{"explain", "github.workflow.run.script_injection"}},
		{name: "explain-group", args: []string{"explain", "github.workflow"}},
		{name: "explain-analyzer", args: []string{"explain", "mise"}},
		{name: "explain-rights", args: []string{"explain", "gitlab.project.merge_request"}},
		{name: "explain-optional-rights", args: []string{"explain", "github.workflow.triggers"}},
		{name: "explain-public-rights", args: []string{"explain", "github.repository.protection"}},
		{name: "explain-unknown-code", args: []string{"explain", "BOGUS"}},
		{name: "explain-new-code", args: []string{"explain", "GL-CI-IMAGE-1"}},
		{name: "explain-code", args: []string{"explain", "ISSUE-101"}},
		{name: "explain-code-of-two-controls", args: []string{"explain", "ISSUE-102"}},
		{name: "explain-mise", args: []string{"explain", "mise.sources"}},
		{name: "explain-no-argument", args: []string{"explain"}},
		{name: "explain-list", args: []string{"explain", "--list"}},
	}
	runCases(t, tests)
}
