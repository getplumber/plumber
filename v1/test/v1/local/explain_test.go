//go:build cli

package local

import "testing"

func TestExplain(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "explain-control", args: []string{"explain", "container"}},
		{name: "explain-unknown-code", args: []string{"explain", "BOGUS"}},
		{name: "explain-code", args: []string{"explain", "ISSUE-101"}},
		{name: "explain-no-argument", args: []string{"explain"}},
		{name: "explain-list", args: []string{"explain", "--list"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
