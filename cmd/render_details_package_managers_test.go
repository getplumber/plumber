package cmd

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/control"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
)

// TestBuildControlStats_PackageManagers pins the stat block of
// packageManagersMustBeCompliant on both providers: the mise configs read,
// the tool requests they declare (every config's tools, summed), and the
// findings, in that order. A swapped or wrong value would mislabel the
// compliance report.
func TestBuildControlStats_PackageManagers(t *testing.T) {
	scan := &ir.MiseScan{Configs: []ir.MiseConfig{
		{Path: "mise.toml", Tools: []ir.MiseTool{{Name: "node"}, {Name: "age"}}},
		{Path: "svc/mise.toml", Tools: []ir.MiseTool{{Name: "go"}}},
	}}
	findings := []opaengine.Finding{{Code: "ISSUE-1001"}, {Code: "ISSUE-1004"}, {Code: "ISSUE-1009"}, {Code: "ISSUE-1008"}}
	want := []statLine{
		{Label: "mise Configs Checked", Value: "2"},
		{Label: "mise Tools Checked", Value: "3"},
		{Label: "Issues Found", Value: "4"},
	}

	t.Run("github", func(t *testing.T) {
		stats := &control.GitHubAnalysisStats{}
		stats.MiseConfigsTotal, stats.MiseToolsTotal = control.MiseTotals(scan)
		got := buildGitHubControlStats("packageManagersMustBeCompliant", stats, findings)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("stats = %+v, want %+v", got, want)
		}
	})
	t.Run("gitlab", func(t *testing.T) {
		result := &control.AnalysisResult{Pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, Mise: scan}}
		got := buildGitLabControlStats("packageManagersMustBeCompliant", result, nil, findings)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("stats = %+v, want %+v", got, want)
		}
	})
	t.Run("gitlab without a scan counts zero", func(t *testing.T) {
		got := buildGitLabControlStats("packageManagersMustBeCompliant", &control.AnalysisResult{}, nil, nil)
		wantZero := []statLine{
			{Label: "mise Configs Checked", Value: "0"},
			{Label: "mise Tools Checked", Value: "0"},
			{Label: "Issues Found", Value: "0"},
		}
		if !reflect.DeepEqual(got, wantZero) {
			t.Fatalf("stats = %+v, want %+v", got, wantZero)
		}
	})
}
