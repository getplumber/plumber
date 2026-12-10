package cmd

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// TestBuildControlStats_AuthorizedRunners pins the stat block of jobsMustRunOnAuthorizedRunners
// on both providers: ISSUE-511 counted as unauthorized runners, ISSUE-512 as runners decided
// at run time, any other code ignored. A swapped counter would mislabel the report.
func TestBuildControlStats_AuthorizedRunners(t *testing.T) {
	findings := []opaengine.Finding{{Code: "ISSUE-511"}, {Code: "ISSUE-511"}, {Code: "ISSUE-512"}, {Code: "ISSUE-803"}}
	want := []statLine{
		{Label: "Unauthorized Runners", Value: "2"},
		{Label: "Runners Decided At Run Time", Value: "1"},
	}
	tests := map[string]func() []statLine{
		"github": func() []statLine {
			return buildGitHubControlStats("jobsMustRunOnAuthorizedRunners", &control.GitHubAnalysisStats{}, findings)
		},
		"gitlab": func() []statLine {
			return buildGitLabControlStats("jobsMustRunOnAuthorizedRunners", &control.AnalysisResult{}, nil, findings)
		},
	}
	for name, stats := range tests {
		t.Run(name, func(t *testing.T) {
			if got := stats(); !reflect.DeepEqual(got, want) {
				t.Fatalf("stats = %+v, want %+v", got, want)
			}
		})
	}
}
