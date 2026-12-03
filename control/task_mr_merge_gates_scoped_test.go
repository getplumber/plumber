package control

import (
	"testing"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	"github.com/getplumber/plumber/internal/platform"
)

func strPtrT(v string) *string { return &v }

// gateDetails is a project_details lane whose merge method is "merge" and
// whose other settings are as mrDetails documents; the two gates are served
// only when the pointers are non-nil.
func gateDetails(pipelines, threads *bool) *platform.ProjectDetails {
	return &platform.ProjectDetails{
		DefaultBranch: "main", PathWithNamespace: "group/project",
		MergeMethod: strPtrT("merge"), SquashOption: strPtrT("always"),
		MergePipelinesEnabled: boolPtrT(true), MergeTrainsEnabled: boolPtrT(false),
		AllowMergeOnSkippedPipeline: boolPtrT(true), ResolveOutdatedDiffDiscussions: boolPtrT(false),
		PrintingMergeRequestLinkEnabled: boolPtrT(true), RemoveSourceBranchAfterMerge: boolPtrT(false),
		PipelinesMustSucceed: pipelines, AllThreadsMustBeResolved: threads,
	}
}

func mrPolicy(c *configuration.MRSettingsControlConfig) *configuration.PlumberConfig {
	c.Enabled = boolPtrT(true)
	return &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{MergeRequestSettingsMustBeCompliant: c}}}
}

// scopedMRResult builds the platform-mode run from a snapshot and re-evaluates
// it for one policy under a (possibly different) local configuration.
func scopedMRResult(t *testing.T, details *platform.ProjectDetails, local, policy *configuration.PlumberConfig, runMark bool) *AnalysisResult {
	t.Helper()
	run := &platform.RunContext{Endpoint: "https://platform.test", ProjectPath: "group/project",
		Context: &platform.ProjectContext{Snapshot: platform.Snapshot{Data: &platform.SnapshotData{
			SchemaVersion: platform.SnapshotSchemaV2, ProjectDetails: details}}}}
	data, served := gitlab.ProtectionFromSnapshot(run)
	if !served {
		t.Fatal("an engaged run must be served from the snapshot")
	}
	pipeline := gitlab.ToNormalizedPipeline("group/project", "main", ".gitlab-ci.yml", nil, nil, data, nil, nil, nil)
	result := &AnalysisResult{CiValid: true, Pipeline: pipeline, ProtectionData: data, CollectedLanes: map[string]bool{laneGitLabProtection: true}}
	if runMark {
		// The run-level mark, as the local config expecting a gate leaves it.
		result.MarkNotEvaluable(controlMRSettings, ReasonSnapshotLacksMergeGates)
	}
	scoped, _, ok := ReEvaluateForConfig(result, &configuration.Configuration{PlumberConfig: local}, configuration.ProviderGitLab, policy)
	if !ok {
		t.Fatal("a run retaining its pipeline must re-evaluate")
	}
	return scoped
}

func findings506(r *AnalysisResult) (n int, deviating []string, msg string) {
	for _, f := range r.Findings {
		if f.Code == string(CodeMRSettingsNonCompliant) {
			n++
			msg = f.Message
			if v, ok := f.Data["deviatingSettings"].([]any); ok {
				for _, s := range v {
					deviating = append(deviating, s.(string))
				}
			}
		}
	}
	return n, deviating, msg
}

// Thread 1: the run-level gate mark comes from the LOCAL config, and a policy
// that expects no gate must keep its real finding; ReEvaluateForConfig applies
// the gap logic with the scoped config itself.
func TestReEvaluateForConfigDoesNotCopyTheRunLevelGateMark(t *testing.T) {
	local := mrPolicy(&configuration.MRSettingsControlConfig{PipelinesMustSucceed: boolPtrT(true)})
	policy := mrPolicy(&configuration.MRSettingsControlConfig{MergeMethod: strPtrT("ff")})
	scoped := scopedMRResult(t, gateDetails(nil, nil), local, policy, true)
	if reason, na := scoped.NotEvaluableReason(controlMRSettings); na {
		t.Fatalf("a policy expecting no gate must not inherit the run-level gate mark, got %q", reason)
	}
	if n, _, _ := findings506(scoped); n != 1 {
		t.Fatalf("want the merge method finding, got %d ISSUE-506 findings", n)
	}
}
