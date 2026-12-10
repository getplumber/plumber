package control

import (
	"strings"
	"testing"

	glab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/platform"
)

// A platform snapshot stored before the two merge gates carries no value for
// them, and the projection reads false. A policy expecting a gate nobody read
// must not pass on it (I5): with no ISSUE-506 finding the control is not
// evaluable with ReasonSnapshotLacksMergeGates; a finding on the settings that
// were read stands. Each gate is judged on its own.
func TestMarkMergeGatesGap(t *testing.T) {
	cfgWith := func(c *configuration.MRSettingsControlConfig) *configuration.Configuration {
		return &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{
			GitLab: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
				MergeRequestSettingsMustBeCompliant: c,
			}},
		}}
	}
	ff := "ff"
	pipelinesExpected := &configuration.MRSettingsControlConfig{Enabled: boolPtrT(true), PipelinesMustSucceed: boolPtrT(true)}
	threadsExpected := &configuration.MRSettingsControlConfig{Enabled: boolPtrT(true), AllThreadsMustBeResolved: boolPtrT(true)}
	noGate := &configuration.MRSettingsControlConfig{Enabled: boolPtrT(true), MergeMethod: &ff}
	run := func(c *configuration.MRSettingsControlConfig, pipelinesKnown, threadsKnown, finding bool) *AnalysisResult {
		r := &AnalysisResult{ProtectionData: &gitlab.GitlabProtectionAnalysisData{
			MRSettings:                    &glab.Project{},
			PipelinesMustSucceedKnown:     pipelinesKnown,
			AllThreadsMustBeResolvedKnown: threadsKnown,
		}}
		if finding {
			r.Findings = []opaengine.Finding{{Code: string(CodeMRSettingsNonCompliant)}}
		}
		markMergeGatesGap(r, cfgWith(c))
		return r
	}
	if reason, ok := run(pipelinesExpected, false, true, false).NotEvaluableReason(controlMRSettings); !ok || reason != ReasonSnapshotLacksMergeGates {
		t.Fatalf("unread expected gate, no finding: want not evaluable with %q, got %q (%v)", ReasonSnapshotLacksMergeGates, reason, ok)
	}
	if _, ok := run(pipelinesExpected, false, true, true).NotEvaluableReason(controlMRSettings); ok {
		t.Fatal("a real finding on the settings that were read must stand")
	}
	if _, ok := run(pipelinesExpected, true, false, false).NotEvaluableReason(controlMRSettings); ok {
		t.Fatal("a gate that was read must be evaluated, whatever the other one holds")
	}
	if _, ok := run(threadsExpected, true, false, false).NotEvaluableReason(controlMRSettings); !ok {
		t.Fatal("the unread gate the policy expects must follow the unread rule")
	}
	for _, known := range []bool{false, true} {
		if _, ok := run(noGate, known, known, false).NotEvaluableReason(controlMRSettings); ok {
			t.Fatalf("no gate expected must evaluate whatever the flags say (known=%v)", known)
		}
	}
	nilSettings := &AnalysisResult{ProtectionData: &gitlab.GitlabProtectionAnalysisData{}}
	markMergeGatesGap(nilSettings, cfgWith(pipelinesExpected))
	if _, ok := nilSettings.NotEvaluableReason(controlMRSettings); ok {
		t.Fatal("nil settings are status.go's business, not this guard's")
	}
}

// The real platform-mode path through the guard: a project_details lane is
// projected by gitlab.ProtectionFromSnapshot, the IR is built from it, and a
// policy expecting pipelinesMustSucceed is evaluated by ReEvaluateForConfig.
// A pre-gate snapshot (both gates absent) is not evaluable with
// snapshot_lacks_merge_gates and carries no ISSUE-506 finding (I5); once both
// gates are served the control evaluates and the deviation is reported.
func TestReEvaluateForConfigMergeGatesOnThePlatformPath(t *testing.T) {
	policy := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{
			MergeRequestSettingsMustBeCompliant: &configuration.MRSettingsControlConfig{
				Enabled: boolPtrT(true), PipelinesMustSucceed: boolPtrT(true),
			},
		}}}
	conf := &configuration.Configuration{PlumberConfig: policy}

	reEvaluate := func(t *testing.T, gates *bool) *AnalysisResult {
		t.Helper()
		str := func(v string) *string { return &v }
		details := &platform.ProjectDetails{
			DefaultBranch:                   "main",
			PathWithNamespace:               "group/project",
			MergeMethod:                     str("ff"),
			SquashOption:                    str("always"),
			MergePipelinesEnabled:           boolPtrT(true),
			MergeTrainsEnabled:              boolPtrT(false),
			AllowMergeOnSkippedPipeline:     boolPtrT(true),
			ResolveOutdatedDiffDiscussions:  boolPtrT(false),
			PrintingMergeRequestLinkEnabled: boolPtrT(true),
			RemoveSourceBranchAfterMerge:    boolPtrT(false),
			PipelinesMustSucceed:            gates,
		}
		if gates != nil {
			g := *gates
			details.AllThreadsMustBeResolved = &g
		}
		run := &platform.RunContext{
			Endpoint:    "https://platform.test",
			ProjectPath: "group/project",
			Context: &platform.ProjectContext{Snapshot: platform.Snapshot{Data: &platform.SnapshotData{
				SchemaVersion:  platform.SnapshotSchemaV2,
				ProjectDetails: details,
			}}},
		}
		data, served := gitlab.ProtectionFromSnapshot(run)
		if !served {
			t.Fatal("an engaged run must be served from the snapshot")
		}
		pipeline := gitlab.ToNormalizedPipeline("group/project", "main", ".gitlab-ci.yml", nil, nil, data, nil, nil, nil)
		result := &AnalysisResult{CiValid: true, Pipeline: pipeline, ProtectionData: data, CollectedLanes: map[string]bool{laneGitLabProtection: true}}
		scoped, _, ok := ReEvaluateForConfig(result, conf, configuration.ProviderGitLab, policy)
		if !ok {
			t.Fatal("a run retaining its pipeline must re-evaluate")
		}
		return scoped
	}
	count506 := func(r *AnalysisResult) (n int, msg string) {
		for _, f := range r.Findings {
			if f.Code == string(CodeMRSettingsNonCompliant) {
				n++
				msg = f.Message
			}
		}
		return n, msg
	}

	t.Run("pre-gate snapshot is not evaluable and carries no finding", func(t *testing.T) {
		scoped := reEvaluate(t, nil)
		if reason, ok := scoped.NotEvaluableReason(controlMRSettings); !ok || reason != ReasonSnapshotLacksMergeGates {
			t.Fatalf("want not evaluable with %q, got %q (%v)", ReasonSnapshotLacksMergeGates, reason, ok)
		}
		if n, _ := count506(scoped); n != 0 {
			t.Fatalf("a not evaluable control must carry no ISSUE-506 finding, got %d", n)
		}
	})

	t.Run("served gates are evaluated and the deviation is reported", func(t *testing.T) {
		scoped := reEvaluate(t, boolPtrT(false))
		if reason, ok := scoped.NotEvaluableReason(controlMRSettings); ok {
			t.Fatalf("served gates must evaluate, got not evaluable %q", reason)
		}
		n, msg := count506(scoped)
		if n != 1 {
			t.Fatalf("want one ISSUE-506 finding, got %d", n)
		}
		if want := "Pipelines must succeed is disabled (expected enabled)"; !strings.Contains(msg, want) {
			t.Fatalf("message %q lacks %q", msg, want)
		}
	})
}
