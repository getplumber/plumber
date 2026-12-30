//go:build cli

package local

import "testing"

func TestCompletion(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "completion", args: []string{"completion"}},
		{name: "completion-bash", args: []string{"completion", "bash"}},
		{name: "complete-commands", args: []string{"__complete", ""}},
		{name: "complete-log-level", args: []string{"__complete", "analyze", "--log-level", ""}},
		{name: "complete-providers", args: []string{"__complete", "config", "generate", "--providers", ""}},
		{name: "complete-control", args: []string{"__complete", "explain", ""}},
	}
	runCases(t, tests)
}
