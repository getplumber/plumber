package control

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/getplumber/plumber/configuration"
	defaultconfig "github.com/getplumber/plumber/defaultConfig"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/platform"
	"github.com/getplumber/plumber/policies"
	"github.com/sirupsen/logrus"
)

// attributionSignals are the IR fields that only exist because the git
// host's config-merge response reported where each include and job came
// from. A rule reading any of them cannot be trusted on a merged YAML
// document alone.
//
// originKind/overridden are on the list for a reason found the hard way:
// they are per-JOB attribution, and without it every component- or
// template-supplied job is classified "hardcoded". That does not merely
// hide findings, it INVENTS them — an upstream job's legitimate
// `when: never` reads as project-side tampering.
var attributionSignals = []string{
	"input.pipeline.includes",
	"originKind",
	".overridden",
	"overriddenKeys",
}

// TestControlsRequiringIncludeAttributionMatchesPolicies derives the set
// from the policy sources themselves and fails when the hand-maintained
// list drifts.
//
// The derivation is the definition: a rule reading any attribution signal
// needs the git host's merge response, which a platform-supplied merged
// document does not carry. A rule added later that reads one without being
// listed here would either pass silently over an empty include list or
// invent findings from misattributed jobs, on every platform-sourced run.
func TestControlsRequiringIncludeAttributionMatchesPolicies(t *testing.T) {
	codeRe := regexp.MustCompile(`"(ISSUE-\d+)"`)

	derived := map[string]bool{}
	err := fs.WalkDir(policies.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".rego" {
			return err
		}
		src, readErr := fs.ReadFile(policies.FS, path)
		if readErr != nil {
			return readErr
		}
		usesAttribution := false
		for _, signal := range attributionSignals {
			if strings.Contains(string(src), signal) {
				usesAttribution = true
				break
			}
		}
		if !usesAttribution {
			return nil
		}
		for _, m := range codeRe.FindAllStringSubmatch(string(src), -1) {
			info := LookupCode(ErrorCode(m[1]))
			if info == nil {
				t.Errorf("%s emits %s, which has no entry in the code registry", path, m[1])
				continue
			}
			derived[info.ControlName] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk policies: %v", err)
	}
	if len(derived) == 0 {
		t.Fatal("no policy reads input.pipeline.includes — the derivation is broken, not the list")
	}

	got := append([]string(nil), controlsRequiringIncludeAttribution...)
	sort.Strings(got)
	want := make([]string, 0, len(derived))
	for name := range derived {
		want = append(want, name)
	}
	sort.Strings(want)

	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("controlsRequiringIncludeAttribution has drifted from the policies:\n"+
			" list:    %v\n derived: %v\n"+
			"Update the list in control/lanes.go to match the rules that read input.pipeline.includes.",
			got, want)
	}
}

// TestControlsIndependentOfMergedConfigAreRealControls: a typo here would
// silently reclassify nothing, and the control it meant to exempt would
// report not_evaluable on every run without a merged config.
func TestControlsIndependentOfMergedConfigAreRealControls(t *testing.T) {
	// Checked against the ISSUE-code registry rather than a catalog, which
	// needs a loaded config: a control name is real exactly when at least
	// one registered code is attributed to it.
	for name := range controlsIndependentOfMergedConfig {
		if len(CodesForControl(name)) == 0 {
			t.Errorf("controlsIndependentOfMergedConfig names %q, which no ISSUE code is registered to", name)
		}
	}
	for _, name := range controlsRequiringIncludeAttribution {
		if len(CodesForControl(name)) == 0 {
			t.Errorf("controlsRequiringIncludeAttribution names %q, which no ISSUE code is registered to", name)
		}
	}
}

func TestMarkNotEvaluable(t *testing.T) {
	t.Run("records the reason", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkNotEvaluable("someControl", ReasonResolutionUnavailable)
		if r.NotEvaluable["someControl"] != ReasonResolutionUnavailable {
			t.Fatalf("got %v", r.NotEvaluable)
		}
	})

	t.Run("the first reason wins", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkNotEvaluable("c", ReasonIncludeAttributionUnavailable)
		r.MarkNotEvaluable("c", ReasonResolutionUnavailable)
		if r.NotEvaluable["c"] != ReasonIncludeAttributionUnavailable {
			t.Fatalf("the earliest, most specific reason must survive, got %q", r.NotEvaluable["c"])
		}
	})

	t.Run("tolerates a nil result and an empty name", func(t *testing.T) {
		var r *AnalysisResult
		r.MarkNotEvaluable("c", "reason") // must not panic
		r2 := &AnalysisResult{}
		r2.MarkNotEvaluable("", "reason")
		if len(r2.NotEvaluable) != 0 {
			t.Fatalf("an empty control name must record nothing, got %v", r2.NotEvaluable)
		}
	})
}

func TestMarkMergedConfigUnavailable(t *testing.T) {
	entries := []ControlEntry{
		{ControlName: "branchMustBeProtected"},
		{ControlName: "pipelineMustNotEnableDebugTrace"},
		{ControlName: "pipelineMustIncludeComponent"},
		{ControlName: "containerImageMustNotUseForbiddenTags"},
	}
	r := &AnalysisResult{}
	r.MarkMergedConfigUnavailable(entries, ReasonResolutionUnavailable)

	if r.NotEvaluable["branchMustBeProtected"] != "" {
		t.Fatal("branchMustBeProtected reads the protection API, not the pipeline: an unavailable CI config says nothing about it")
	}
	for _, e := range entries {
		if controlsIndependentOfMergedConfig[e.ControlName] {
			continue
		}
		if r.NotEvaluable[e.ControlName] != ReasonResolutionUnavailable {
			t.Fatalf("%s reads the merged pipeline and must be not_evaluable without one", e.ControlName)
		}
	}
}

func TestMarkIncludeAttributionUnavailable(t *testing.T) {
	r := &AnalysisResult{}
	r.MarkIncludeAttributionUnavailable(nil)
	for _, name := range controlsRequiringIncludeAttribution {
		if r.NotEvaluable[name] != ReasonIncludeAttributionUnavailable {
			t.Fatalf("%s must be marked, got %q", name, r.NotEvaluable[name])
		}
	}
	// A merged config IS available in this state, so pipeline controls that
	// do not reason about includes must stay evaluable.
	if _, marked := r.NotEvaluable["pipelineMustNotEnableDebugTrace"]; marked {
		t.Fatal("a control reading only the merged pipeline must stay evaluable when only include attribution is missing")
	}
}

// TestStatusFor_NotEvaluableWinsInBothDirections pins the ordering.
//
// not_evaluable beats a findings count, which is the opposite of the
// general "findings win over degradation" rule elsewhere in StatusFor. The
// difference is what the missing data does: a run-wide degradation means
// data is ABSENT, so what was found is still real; a dead lane can mean
// data is WRONG. Without include attribution a component's job is
// indistinguishable from one the project wrote, and rules keyed on that
// distinction fire on upstream jobs behaving normally. Those findings are
// dropped (DropNotEvaluableFindings), so a non-zero count here can only be
// stale and must not be reported as a real failure.
func TestStatusFor_NotEvaluableWinsInBothDirections(t *testing.T) {
	entry := ControlEntry{ControlName: "pipelineMustNotEnableDebugTrace"}
	result := &AnalysisResult{
		CiValid:      true,
		NotEvaluable: map[string]string{"pipelineMustNotEnableDebugTrace": ReasonResolutionUnavailable},
	}

	if got := StatusFor(entry, result, 0); got != StatusError {
		t.Fatalf("an empty findings list on a dead lane must be %q, got %q", StatusError, got)
	}
	if got := StatusFor(entry, result, 2); got != StatusError {
		t.Fatalf("findings derived from a dead lane are not trustworthy: want %q, got %q", StatusError, got)
	}
	if got := StatusFor(ControlEntry{ControlName: "pipelineMustNotEnableDebugTrace", Skipped: true}, result, 0); got != StatusSkipped {
		t.Fatalf("an explicitly disabled control stays %q, got %q", StatusSkipped, got)
	}

	// A control NOT in the map is unaffected in both directions.
	other := ControlEntry{ControlName: "pipelineMustNotUseDockerInDocker"}
	if got := StatusFor(other, result, 0); got != StatusPassed {
		t.Fatalf("an unaffected control must still pass, got %q", got)
	}
	if got := StatusFor(other, result, 3); got != StatusFailed {
		t.Fatalf("an unaffected control must still report its findings, got %q", got)
	}
}

// TestDropNotEvaluableFindings: a control that could not be evaluated
// reports nothing, so fabricated findings never reach an artifact, the
// score, or the platform.
func TestDropNotEvaluableFindings(t *testing.T) {
	// ISSUE-410 belongs to securityJobsMustNotBeWeakened, ISSUE-103 to a
	// control that stays evaluable.
	result := &AnalysisResult{
		Findings: []opaengine.Finding{
			{Code: "ISSUE-410"}, {Code: "ISSUE-103"}, {Code: "ISSUE-410"},
		},
		NotEvaluable: map[string]string{
			"securityJobsMustNotBeWeakened": ReasonIncludeAttributionUnavailable,
		},
	}

	result.DropNotEvaluableFindings()

	if len(result.Findings) != 1 {
		t.Fatalf("want only the evaluable control's finding, got %d: %+v", len(result.Findings), result.Findings)
	}
	if result.Findings[0].Code != "ISSUE-103" {
		t.Fatalf("the surviving finding must be the evaluable one, got %q", result.Findings[0].Code)
	}
}

func TestDropNotEvaluableFindings_NoOpCases(t *testing.T) {
	t.Run("nothing marked keeps every finding", func(t *testing.T) {
		r := &AnalysisResult{Findings: []opaengine.Finding{{Code: "ISSUE-410"}}}
		r.DropNotEvaluableFindings()
		if len(r.Findings) != 1 {
			t.Fatalf("got %d", len(r.Findings))
		}
	})
	t.Run("an unregistered code is kept", func(t *testing.T) {
		// A code with no registry entry cannot be attributed to a control,
		// so it cannot be shown to be fabricated. Keeping it is the
		// conservative choice: dropping findings we cannot classify would
		// hide real ones.
		r := &AnalysisResult{
			Findings:     []opaengine.Finding{{Code: "ISSUE-NOT-REAL"}},
			NotEvaluable: map[string]string{"someControl": ReasonResolutionUnavailable},
		}
		r.DropNotEvaluableFindings()
		if len(r.Findings) != 1 {
			t.Fatalf("got %d", len(r.Findings))
		}
	})
	t.Run("nil result does not panic", func(t *testing.T) {
		var r *AnalysisResult
		r.DropNotEvaluableFindings()
	})
}

// The settings-level controls main gained while platform mode was in review
// read the protection / settings APIs, never the merged pipeline. If they
// are missing from controlsIndependentOfMergedConfig they get marked
// not_evaluable on a run whose CI config was unavailable but whose settings
// were collected perfectly well - findings silently withheld rather than
// invented, but wrong either way.
//
// This is the specific drift a long-lived branch produces: the list was
// correct when it was written and stale by the time it merged.
func TestSettingsControlsSurviveAnUnavailableMergedConfig(t *testing.T) {
	settingsControls := []string{
		"branchMustBeProtected",
		"cicdVariablesMustBeProtected",
		"cicdVariablesMustBeMasked",
		"mergeRequestApprovalRulesMustRequireMinimumApprovals",
		"mergeRequestApprovalRulesMustCoverAllProtectedBranches",
		"mergeRequestApprovalSettingsMustBeCompliant",
		"mergeRequestSettingsMustBeCompliant",
		"projectMustHaveSecurityPolicySource",
	}
	entries := make([]ControlEntry, 0, len(settingsControls)+1)
	for _, name := range settingsControls {
		entries = append(entries, ControlEntry{ControlName: name})
	}
	// One genuine pipeline control, which MUST be marked.
	entries = append(entries, ControlEntry{ControlName: "pipelineMustNotEnableDebugTrace"})

	r := &AnalysisResult{}
	r.MarkMergedConfigUnavailable(entries, ReasonResolutionUnavailable)

	for _, name := range settingsControls {
		if reason, marked := r.NotEvaluable[name]; marked {
			t.Errorf("%s reads a project setting, not the merged pipeline, but was marked %q when the config was unavailable", name, reason)
		}
	}
	if _, marked := r.NotEvaluable["pipelineMustNotEnableDebugTrace"]; !marked {
		t.Error("a genuine pipeline control must still be marked when no merged config is available")
	}
}

// Every control named in snapshotLaneControls / controlsWithNoPlatformLane
// must be a real registered control, or the mapping silently marks nothing.
func TestPlatformLaneMapsNameRealControls(t *testing.T) {
	check := func(name string) {
		t.Helper()
		if len(CodesForControl(name)) == 0 {
			t.Errorf("%q has no ISSUE code registered to it - a renamed or removed control leaves this mapping dead", name)
		}
	}
	for lane, names := range snapshotLaneControls {
		if lane == "" {
			t.Error("a lane identifier must not be empty")
		}
		for _, n := range names {
			check(n)
		}
	}
	for n := range controlsWithNoPlatformLane {
		check(n)
	}
}

// A lane the platform reports as a FAILED collection must mark its controls
// not_evaluable. The distinction it encodes: an absent-and-unlisted lane is
// honestly empty and a control may FAIL against it, which is exactly what
// the platform's own zero-protections fix restored.
func TestMarkDegradedSnapshotLanes(t *testing.T) {
	entries := []ControlEntry{
		{ControlName: "branchMustBeProtected"},
		{ControlName: "cicdVariablesMustBeMasked"},
		{ControlName: "cicdVariablesMustBeProtected"},
		{ControlName: "pipelineMustNotEnableDebugTrace"},
	}

	t.Run("a degraded lane marks only its own controls", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "2", "variables"))
		if r.NotEvaluable["cicdVariablesMustBeMasked"] != ReasonSnapshotLaneDegraded {
			t.Error("a degraded variables lane must mark the variable controls")
		}
		if r.NotEvaluable["cicdVariablesMustBeProtected"] != ReasonSnapshotLaneDegraded {
			t.Error("both variable controls read the same lane")
		}
		if _, marked := r.NotEvaluable["branchMustBeProtected"]; marked {
			t.Error("an unrelated lane must not be marked")
		}
		if _, marked := r.NotEvaluable["pipelineMustNotEnableDebugTrace"]; marked {
			t.Error("a pipeline control has no settings lane and must not be marked by this path")
		}
	})

	t.Run("a healthy snapshot marks no lane control", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "2"))
		for _, e := range entries {
			if _, marked := r.NotEvaluable[e.ControlName]; marked {
				t.Errorf("%s must evaluate normally when nothing is degraded", e.ControlName)
			}
		}
	})

	t.Run("a pre-v2 snapshot cannot report degradation", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "1", "variables"))
		if _, marked := r.NotEvaluable["cicdVariablesMustBeMasked"]; marked {
			t.Error("below schema v2 degraded_fields is not trustworthy and must not drive marking")
		}
	})

	// Both lanes are served today (project_details since 2026-08-27, its
	// eight merge settings since 2026-08-28, security_policy_project since
	// 2026-08-27), so neither control may be written off as unservable any
	// more. Marking them lane_not_served made ISSUE-506 and ISSUE-601
	// permanently not_evaluable in platform mode over data the platform was
	// already sending.
	t.Run("the two newly served controls are not written off", func(t *testing.T) {
		r := &AnalysisResult{}
		served := append(entries,
			ControlEntry{ControlName: "projectMustHaveSecurityPolicySource"},
			ControlEntry{ControlName: "mergeRequestSettingsMustBeCompliant"},
		)
		r.MarkDegradedSnapshotLanes(served, runWithDegraded(t, "2"))
		for _, name := range []string{"projectMustHaveSecurityPolicySource", "mergeRequestSettingsMustBeCompliant"} {
			if reason, marked := r.NotEvaluable[name]; marked {
				t.Errorf("%s reads a lane the snapshot serves, got marked %q", name, reason)
			}
		}
	})

	// The other half of serving a lane: when the platform reports that lane
	// as a FAILED collection, its control must abstain rather than fail the
	// project against settings nobody read.
	t.Run("a degraded project_details lane degrades the merge-settings control", func(t *testing.T) {
		r := &AnalysisResult{}
		served := append(entries, ControlEntry{ControlName: "mergeRequestSettingsMustBeCompliant"})
		r.MarkDegradedSnapshotLanes(served, runWithDegraded(t, "2", platform.DegradedFieldProjectDetails))
		if r.NotEvaluable["mergeRequestSettingsMustBeCompliant"] != ReasonSnapshotLaneDegraded {
			t.Errorf("a failed project_details collection must degrade ISSUE-506, got %v", r.NotEvaluable)
		}
		if _, marked := r.NotEvaluable["branchMustBeProtected"]; marked {
			t.Error("an unrelated lane must not be marked")
		}
	})

	t.Run("a degraded security_policy_project lane degrades its control", func(t *testing.T) {
		r := &AnalysisResult{}
		served := append(entries, ControlEntry{ControlName: "projectMustHaveSecurityPolicySource"})
		r.MarkDegradedSnapshotLanes(served, runWithDegraded(t, "2", platform.DegradedFieldSecurityPolicyProject))
		if r.NotEvaluable["projectMustHaveSecurityPolicySource"] != ReasonSnapshotLaneDegraded {
			t.Errorf("an unread linkage must degrade ISSUE-601, got %v", r.NotEvaluable)
		}
	})

	// The third state, and the one that used to disappear: a snapshot from a
	// platform that predates these lanes (they arrived 2026-08-27) carries
	// neither key, and nothing failed. The controls cannot evaluate, and
	// they have to SAY so - the verdict is already honest through StatusFor,
	// but the terminal report's "Not evaluated" bucket and the push's
	// not_evaluable reason both read result.NotEvaluable, so an unmarked
	// control renders as an ordinary one with zero findings and the platform
	// is sent a status with no explanation.
	//
	// lane_not_served, not snapshot_lane_degraded: telling an on-prem
	// operator their collection failed would send them looking for a fault
	// that is not there.
	t.Run("an absent lane says lane_not_served", func(t *testing.T) {
		r := &AnalysisResult{}
		served := append(entries,
			ControlEntry{ControlName: "projectMustHaveSecurityPolicySource"},
			ControlEntry{ControlName: "mergeRequestSettingsMustBeCompliant"},
		)
		run := runWithDegraded(t, "2")
		run.Context.Snapshot.Data.ProjectDetails = nil
		run.Context.Snapshot.Data.SecurityPolicyProject = nil

		r.MarkDegradedSnapshotLanes(served, run)
		for _, name := range []string{"projectMustHaveSecurityPolicySource", "mergeRequestSettingsMustBeCompliant"} {
			if got := r.NotEvaluable[name]; got != ReasonLaneNotServed {
				t.Errorf("%s reads a lane this snapshot does not carry: reason = %q, want %q", name, got, ReasonLaneNotServed)
			}
		}
		if _, marked := r.NotEvaluable["branchMustBeProtected"]; marked {
			t.Error("an unrelated lane must not be marked")
		}
	})

	// A pre-v2 snapshot cannot be trusted about degradation, but absence is
	// still absence: the key is not there, whatever the schema says.
	t.Run("an absent lane says lane_not_served below schema v2 too", func(t *testing.T) {
		r := &AnalysisResult{}
		served := append(entries, ControlEntry{ControlName: "mergeRequestSettingsMustBeCompliant"})
		run := runWithDegraded(t, "1")
		run.Context.Snapshot.Data.ProjectDetails = nil

		r.MarkDegradedSnapshotLanes(served, run)
		if got := r.NotEvaluable["mergeRequestSettingsMustBeCompliant"]; got != ReasonLaneNotServed {
			t.Errorf("reason = %q, want %q: an absent key needs no degraded_fields bookkeeping to be absent", got, ReasonLaneNotServed)
		}
	})

	t.Run("a disabled control is never marked", func(t *testing.T) {
		r := &AnalysisResult{}
		disabled := []ControlEntry{{ControlName: "cicdVariablesMustBeMasked", Skipped: true}}
		r.MarkDegradedSnapshotLanes(disabled, runWithDegraded(t, "2", "variables"))
		if _, marked := r.NotEvaluable["cicdVariablesMustBeMasked"]; marked {
			t.Error("a control the operator turned off was not unevaluated")
		}
	})

	t.Run("standalone mode marks nothing", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, nil)
		if len(r.NotEvaluable) != 0 {
			t.Errorf("without --platform nothing may be marked, got %v", r.NotEvaluable)
		}
	})
}

// runWithDegraded builds a platform RunContext whose snapshot reports the
// given schema version and degraded lanes, so the marking rules can be
// exercised without a live platform.
func runWithDegraded(t *testing.T, schemaVersion string, degraded ...string) *platform.RunContext {
	t.Helper()
	return &platform.RunContext{
		Context: &platform.ProjectContext{
			Snapshot: platform.Snapshot{Data: &platform.SnapshotData{
				SchemaVersion:  schemaVersion,
				DegradedFields: degraded,
				// Present so these cases isolate DEGRADATION. An absent
				// branch_protection or mr_approvals lane degrades its
				// controls on its own (lanesWhoseAbsenceIsAFailure), and an
				// absent project_details, security_policy_project or members marks
				// its control lane_not_served (lanesWhoseAbsenceIsNotServed);
				// either would mask what each case is actually asserting.
				BranchProtection:      json.RawMessage(`{"branches":["main"],"protections":[]}`),
				MrApprovals:           json.RawMessage(`{"rules":[]}`),
				ProjectDetails:        &platform.ProjectDetails{DefaultBranch: "main"},
				SecurityPolicyProject: &platform.SecurityPolicyProject{Known: true},
				Members:               &platform.MemberCounts{},
			}},
		},
	}
}

// ReEvaluateForConfig shallow-copies the run's AnalysisResult so it can
// evaluate under a different config. A shallow copy SHARES the Findings
// slice and the NotEvaluable map with the caller, so a careless
// implementation would let one policy's evaluation rewrite the run's own
// verdict - and every later policy would then evaluate against corrupted
// state. This pins the isolation.
func TestReEvaluateForConfigDoesNotMutateTheRun(t *testing.T) {
	enabled := true
	local := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{
			BranchMustBeProtected: &configuration.BranchProtectionControlConfig{Enabled: &enabled},
		}}}
	conf := &configuration.Configuration{PlumberConfig: local}

	result := &AnalysisResult{
		CiValid:  true,
		Pipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitLab, ProjectPath: "grp/app"},
		Findings: []opaengine.Finding{{Code: "ISSUE-505", Message: "original"}},
	}
	result.MarkNotEvaluable("includesMustBeUpToDate", ReasonIncludeAttributionUnavailable)

	beforeFindings := len(result.Findings)
	beforeReason := result.NotEvaluable["includesMustBeUpToDate"]
	beforeMapLen := len(result.NotEvaluable)

	other := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{
			CicdVariablesMustBeMasked: &configuration.EnabledOnlyControlConfig{Enabled: &enabled},
		}}}
	if _, _, ok := ReEvaluateForConfig(result, conf, "gitlab", other); !ok {
		t.Fatal("a result carrying a pipeline must be re-evaluable")
	}

	if len(result.Findings) != beforeFindings {
		t.Errorf("the run's findings were mutated: %d -> %d", beforeFindings, len(result.Findings))
	}
	if result.Findings[0].Message != "original" {
		t.Errorf("the run's finding content was rewritten: %q", result.Findings[0].Message)
	}
	if len(result.NotEvaluable) != beforeMapLen || result.NotEvaluable["includesMustBeUpToDate"] != beforeReason {
		t.Errorf("the run's NotEvaluable map was mutated: %v", result.NotEvaluable)
	}
	// The caller's Configuration must not have been repointed either.
	if conf.PlumberConfig != local {
		t.Error("the caller's Configuration had its PlumberConfig swapped")
	}
}

// Without a retained pipeline there is nothing to re-evaluate, and the
// caller must keep the run's own verdict rather than receive an empty one
// that would read as a clean pass.
func TestReEvaluateForConfigRefusesWithoutAPipeline(t *testing.T) {
	conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Version: "2.0"}}
	cases := map[string]*AnalysisResult{
		"nil result":  nil,
		"no pipeline": {CiValid: true},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, ok := ReEvaluateForConfig(r, conf, "gitlab", conf.PlumberConfig); ok {
				t.Error("must report ok=false so the caller keeps the run's verdict")
			}
		})
	}
	if _, _, ok := ReEvaluateForConfig(&AnalysisResult{Pipeline: &ir.NormalizedPipeline{}}, nil, "gitlab", nil); ok {
		t.Error("a nil config must report ok=false")
	}
}

// TestReEvaluateForConfigWorksForGitHub covers the provider this function
// silently skipped.
//
// The two providers store their IR in different fields, and this read only
// result.Pipeline - nil on every GitHub run. So it returned ok=false, the
// caller kept the LOCAL config's findings, and pushed them labelled with the
// policy's effective_config. Nothing failed and nothing logged; the verdict
// was simply computed under parameters the policy never asked for.
//
// Platform mode runs for GitHub too, so this affected every GitHub policy
// carrying its own control tree.
func TestReEvaluateForConfigWorksForGitHub(t *testing.T) {
	conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Version: "2.0"}}
	policy := &configuration.PlumberConfig{Version: "2.0"}

	result := &AnalysisResult{
		CiValid:        true,
		GitHubPipeline: &ir.NormalizedPipeline{Provider: ir.ProviderGitHub},
	}
	if _, _, ok := ReEvaluateForConfig(result, conf, "github", policy); !ok {
		t.Fatal("a GitHub run retains its IR in GitHubPipeline and must re-evaluate")
	}

	// The refusal must still hold when neither field is set, so the caller
	// keeps the run's own verdict rather than inventing an empty one.
	if _, _, ok := ReEvaluateForConfig(&AnalysisResult{CiValid: true}, conf, "github", policy); ok {
		t.Error("a run with no IR at all must still report ok=false")
	}
}

// TestReEvaluateForConfig_Row41CollapsesIdentityCollision pins row 41 in the
// per-policy path. action-unpinned (ISSUE-701, declared identity {file, job,
// uses, step}) has two separate deny blocks in its rego file: one for
// step-level `uses:` and one for a job-level `reusableWorkflowUses:` call. A
// job that (synthetically, for this test) carries both an unpinned step and
// an unpinned reusable-workflow call with the SAME ref produces two raw
// findings that differ in Message (the only thing keeping OPA's deny set
// from collapsing them before Go ever sees them) but share every declared
// identity field: same File (both resolve from job.OriginFile), same Job,
// same uses string, and neither gets a resolved step (Line is 0 on both, and
// enrichFindingsWithJobLocation only resolves step from a nonzero Line). The
// per-policy score must count this pair once, the same as
// AggregateIssueCodeCounts would for the run-level score.
func TestReEvaluateForConfig_Row41CollapsesIdentityCollision(t *testing.T) {
	// Pins the previous formula: the expected score is v3's per-code
	// count, which is what the identity dedupe feeds.
	old := ScoreProfile
	ScoreProfile = "v3"
	t.Cleanup(func() { ScoreProfile = old })
	pc := &configuration.PlumberConfig{
		Version: "2.0",
		GitHub: &configuration.ProviderConfig{
			Controls: configuration.ControlsConfig{
				ActionsMustBePinnedByCommitSha: &configuration.ActionsPinnedByShaControlConfig{
					Enabled: boolPtr(true),
				},
			},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitHub,
		Jobs: []ir.Job{{
			Name:                 "build",
			OriginFile:           "workflows/ci.yml",
			Uses:                 []ir.Action{{Uses: "acme/repo@main"}},
			ReusableWorkflowUses: "acme/repo@main",
		}},
	}

	conf := &configuration.Configuration{PlumberConfig: pc}
	scoped, score, ok := ReEvaluateForConfig(&AnalysisResult{CiValid: true, GitHubPipeline: pipeline}, conf, "github", pc)
	if !ok {
		t.Fatal("re-evaluation must succeed")
	}

	var unpinned []opaengine.Finding
	for _, f := range scoped.Findings {
		if f.Code == string(CodeActionUnpinned) {
			unpinned = append(unpinned, f)
		}
	}
	if len(unpinned) != 2 {
		t.Fatalf("fixture must produce 2 raw ISSUE-701 findings (one per deny block), got %d: %+v", len(unpinned), unpinned)
	}
	if unpinned[0].Message == unpinned[1].Message {
		t.Fatalf("the two findings must differ in Message (the step-level and reusable-workflow deny blocks), got identical %q", unpinned[0].Message)
	}

	want := ComputePlumberScore(map[ErrorCode]int{CodeActionUnpinned: 1})
	if score.FinalPoints != want.FinalPoints || score.Score != want.Score {
		t.Fatalf("score = %+v, want %+v (the identity collision must count once)", score, want)
	}
}

// TestReEvaluateForConfig_Row41CountsDistinctIdentitiesSeparately is the
// other half through the per-policy path: two jobs, each with its own
// unpinned reusable-workflow call to the same ref, are genuinely distinct
// ISSUE-701 findings because job is a declared identity field, and both
// must count.
func TestReEvaluateForConfig_Row41CountsDistinctIdentitiesSeparately(t *testing.T) {
	// Pins the previous formula: the expected score is v3's per-code
	// count, which is what the identity dedupe feeds.
	old := ScoreProfile
	ScoreProfile = "v3"
	t.Cleanup(func() { ScoreProfile = old })
	pc := &configuration.PlumberConfig{
		Version: "2.0",
		GitHub: &configuration.ProviderConfig{
			Controls: configuration.ControlsConfig{
				ActionsMustBePinnedByCommitSha: &configuration.ActionsPinnedByShaControlConfig{
					Enabled: boolPtr(true),
				},
			},
		},
	}
	pipeline := &ir.NormalizedPipeline{
		Provider: ir.ProviderGitHub,
		Jobs: []ir.Job{
			{Name: "build", OriginFile: "workflows/ci.yml", ReusableWorkflowUses: "acme/repo@main"},
			{Name: "deploy", OriginFile: "workflows/ci.yml", ReusableWorkflowUses: "acme/repo@main"},
		},
	}

	conf := &configuration.Configuration{PlumberConfig: pc}
	scoped, score, ok := ReEvaluateForConfig(&AnalysisResult{CiValid: true, GitHubPipeline: pipeline}, conf, "github", pc)
	if !ok {
		t.Fatal("re-evaluation must succeed")
	}

	unpinned := 0
	for _, f := range scoped.Findings {
		if f.Code == string(CodeActionUnpinned) {
			unpinned++
		}
	}
	if unpinned != 2 {
		t.Fatalf("fixture must produce 2 raw ISSUE-701 findings (one per job), got %d", unpinned)
	}

	want := ComputePlumberScore(map[ErrorCode]int{CodeActionUnpinned: 2})
	if score.FinalPoints != want.FinalPoints || score.Score != want.Score {
		t.Fatalf("score = %+v, want %+v (a different job is a different identity, both must count)", score, want)
	}
}

// TestReEvaluateForConfigMarksThePolicysOwnControls is the end-to-end half
// of TestPerPolicyMarkingUsesThePolicysOwnControls: it drives the real
// per-policy path rather than the marker in isolation.
//
// The run's not-evaluable set is computed against the LOCAL config, and
// every marker deliberately skips controls that config had DISABLED. A
// policy that ENABLES one of those is then evaluated with nothing marked
// for it, so its findings survive the drop and are pushed as that policy's
// verdict - computed over a lane that supplied nothing. Here the lane in
// question is include attribution on a digest-divergent branch, where the
// per-job origin is WRONG rather than absent, so the finding is fabricated.
func TestReEvaluateForConfigMarksThePolicysOwnControls(t *testing.T) {
	on, off := true, false

	local := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{
			// Disabled locally, exactly as the shipped default has it.
			PipelineMustNotIncludeHardcodedJobs: &configuration.HardcodedJobsControlConfig{Enabled: &off},
		}}}
	policy := &configuration.PlumberConfig{Version: "2.0", GitLab: &configuration.ProviderConfig{
		Controls: configuration.ControlsConfig{
			PipelineMustNotIncludeHardcodedJobs: &configuration.HardcodedJobsControlConfig{Enabled: &on},
		}}}

	// A resolved (digest-divergent) config: the merged YAML is this
	// branch's, the snapshot's includes describe the anchor's, so
	// attribution cannot be trusted for either.
	conf := &configuration.Configuration{
		PlumberConfig: local,
		PlatformRun: &platform.RunContext{
			Context: &platform.ProjectContext{Snapshot: platform.Snapshot{Data: &platform.SnapshotData{
				SchemaVersion:    "2",
				Includes:         []json.RawMessage{json.RawMessage(`{"location":"gitlab.com/c/x@1.0.0","type":"component"}`)},
				BranchProtection: json.RawMessage(`{"branches":["main"],"protections":[]}`),
				MrApprovals:      json.RawMessage(`{"rules":[]}`),
			}}},
			Config: &platform.ConfigResolution{
				Source:     platform.SourceResolved,
				MergedYAML: "stages: [build]",
				Valid:      true,
			},
		},
	}

	// One job the rule fires on. Without attribution this classification is
	// exactly what cannot be trusted: an upstream component's job reads as
	// project-authored.
	result := &AnalysisResult{
		CiValid: true,
		Pipeline: &ir.NormalizedPipeline{
			Provider:    ir.ProviderGitLab,
			ProjectPath: "grp/app",
			Jobs:        []ir.Job{{Name: "build", OriginKind: "hardcoded"}},
		},
	}
	markPlatformLaneGaps(result, conf)

	scoped, _, ok := ReEvaluateForConfig(result, conf, "gitlab", policy)
	if !ok {
		t.Fatal("re-evaluation must succeed with a retained pipeline")
	}
	for _, f := range scoped.Findings {
		if f.Code == "ISSUE-401" {
			t.Fatalf("a control the policy enabled reported a finding over unavailable attribution: %+v", f)
		}
	}
	// Dropping the findings is only half the job. The mark is what StatusFor
	// reads, and without it a control whose lane died is pushed as `pass` -
	// the drop making it look clean instead of making it honest.
	if _, marked := scoped.NotEvaluable["pipelineMustNotIncludeHardcodedJobs"]; !marked {
		t.Fatalf("the policy's own not_evaluable marks must survive the return, got %v", scoped.NotEvaluable)
	}
}

// TestOwnCollectionGapsAreMarkedWithoutPlatformMode covers the honesty gap
// that survived on the mode almost everybody runs.
//
// A tag-vs-branch probe against an include's SOURCE project is a call this
// CLI makes itself, with its own credentials, in every mode. When it fails
// the failure was recorded and then read by nobody outside platform mode, so
// a plain `plumber analyze` reported externalRefsMustNotCollide as a clean
// pass on evidence it never obtained. A token that can read this project but
// not the upstream one hits it every time.
func TestOwnCollectionGapsAreMarkedWithoutPlatformMode(t *testing.T) {
	result := &AnalysisResult{
		CiValid: true,
		PipelineOriginData: &gitlab.GitlabPipelineOriginData{
			RefProbesFailed:      []string{"vendor/components@v1"},
			VersionLookupsFailed: []string{"vendor/components"},
		},
	}

	// No PlatformRun at all: this is the standalone path.
	MarkOwnCollectionGaps(result, nil)

	for _, name := range []string{"externalRefsMustNotCollide", "includesMustBeUpToDate"} {
		if _, marked := result.NotEvaluable[name]; !marked {
			t.Errorf("%s must report not_evaluable when its upstream check failed, got %v", name, result.NotEvaluable)
		}
	}
}

// TestOwnCollectionGapsRespectSkippedControls guards the one thing the
// extraction could have broken: a control the user disabled must stay
// skipped, not be resurrected as an error.
func TestOwnCollectionGapsRespectSkippedControls(t *testing.T) {
	result := &AnalysisResult{
		CiValid: true,
		PipelineOriginData: &gitlab.GitlabPipelineOriginData{
			RefProbesFailed: []string{"vendor/components@v1"},
		},
	}
	entries := []ControlEntry{{ControlName: "externalRefsMustNotCollide", Skipped: true}}

	MarkOwnCollectionGaps(result, entries)

	if _, marked := result.NotEvaluable["externalRefsMustNotCollide"]; marked {
		t.Error("a control the user disabled must stay skipped, not become an error")
	}
}

// TestOwnCollectionGapsStaySilentWhenNothingFailed is the negative case: a
// clean run must mark nothing, or every report grows a phantom error.
func TestOwnCollectionGapsStaySilentWhenNothingFailed(t *testing.T) {
	result := &AnalysisResult{
		CiValid:            true,
		PipelineOriginData: &gitlab.GitlabPipelineOriginData{},
	}
	MarkOwnCollectionGaps(result, nil)
	if len(result.NotEvaluable) != 0 {
		t.Errorf("a clean collection must mark nothing, got %v", result.NotEvaluable)
	}
}

// TestOwnCollectionGaps_PlatformObservationMissing covers the include the
// platform served without the observation that goes with it.
//
// The distinction is worth its own reason. "upstream probe failed" sends an
// operator to look at their token and the source project's permissions;
// nothing was probed here, and nothing about this run's credentials would
// change the answer. What is missing is a fact the platform collects, so the
// reason has to name the platform for the message to lead anywhere.
func TestOwnCollectionGaps_PlatformObservationMissing(t *testing.T) {
	t.Run("the include-reasoning controls report the platform gap", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				ObservationsMissing: []string{"gitlab.com/vendor/comp/build@1.0.0"},
			},
		}

		MarkOwnCollectionGaps(result, nil)

		for _, name := range controlsRequiringIncludeAttribution {
			if got := result.NotEvaluable[name]; got != ReasonPlatformObservationMissing {
				t.Errorf("%s = %q, want %q", name, got, ReasonPlatformObservationMissing)
			}
		}
	})

	t.Run("a control the operator disabled stays skipped", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				ObservationsMissing: []string{"gitlab.com/vendor/comp/build@1.0.0"},
			},
		}
		entries := []ControlEntry{
			{ControlName: "includesMustBeUpToDate", Skipped: true},
			{ControlName: "externalRefsMustNotCollide"},
		}

		MarkOwnCollectionGaps(result, entries)

		if _, marked := result.NotEvaluable["includesMustBeUpToDate"]; marked {
			t.Error("a control the operator turned off was not unevaluated, it was turned off")
		}
		if got := result.NotEvaluable["externalRefsMustNotCollide"]; got != ReasonPlatformObservationMissing {
			t.Errorf("externalRefsMustNotCollide = %q, want %q", got, ReasonPlatformObservationMissing)
		}
	})

	t.Run("the first reason wins over the broader upstream one", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				ObservationsMissing:  []string{"gitlab.com/vendor/comp/build@1.0.0"},
				VersionLookupsFailed: []string{"vendor/comp"},
				RefProbesFailed:      []string{"vendor/comp@1.0.0"},
			},
		}

		MarkOwnCollectionGaps(result, nil)

		for _, name := range []string{"includesMustBeUpToDate", "externalRefsMustNotCollide"} {
			if got := result.NotEvaluable[name]; got != ReasonPlatformObservationMissing {
				t.Errorf("%s = %q, want the more specific %q", name, got, ReasonPlatformObservationMissing)
			}
		}
	})
}

// TestOwnCollectionGaps_VersionObservationMissing covers the version-fact
// counterpart of TestOwnCollectionGaps_PlatformObservationMissing: a
// component catalogue listing, or a versioned project include's tag
// listing, that the platform never served (as opposed to one this run
// attempted and failed). An operator told "upstream probe failed" for a
// fact nobody asked the source project for is sent to check a token and a
// permission that were never involved.
func TestOwnCollectionGaps_VersionObservationMissing(t *testing.T) {
	t.Run("marks only includesMustBeUpToDate, nothing else", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				VersionObservationsMissing: []string{"vendor/comp"},
			},
		}

		MarkOwnCollectionGaps(result, nil)

		if got := result.NotEvaluable["includesMustBeUpToDate"]; got != ReasonPlatformObservationMissing {
			t.Errorf("includesMustBeUpToDate = %q, want %q", got, ReasonPlatformObservationMissing)
		}
		if len(result.NotEvaluable) != 1 {
			t.Errorf("expected only includesMustBeUpToDate marked, got %v", result.NotEvaluable)
		}
	})

	t.Run("wins over a genuinely failed lookup on the same control", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				VersionObservationsMissing: []string{"vendor/comp"},
				VersionLookupsFailed:       []string{"vendor/other-comp"},
			},
		}

		MarkOwnCollectionGaps(result, nil)

		if got := result.NotEvaluable["includesMustBeUpToDate"]; got != ReasonPlatformObservationMissing {
			t.Errorf("includesMustBeUpToDate = %q, want the more specific %q", got, ReasonPlatformObservationMissing)
		}
	})

	t.Run("a control the operator disabled stays skipped", func(t *testing.T) {
		result := &AnalysisResult{
			CiValid: true,
			PipelineOriginData: &gitlab.GitlabPipelineOriginData{
				VersionObservationsMissing: []string{"vendor/comp"},
			},
		}
		entries := []ControlEntry{{ControlName: "includesMustBeUpToDate", Skipped: true}}

		MarkOwnCollectionGaps(result, entries)

		if _, marked := result.NotEvaluable["includesMustBeUpToDate"]; marked {
			t.Error("a control the operator turned off was not unevaluated, it was turned off")
		}
	})
}

// TestMarkFailedCollections pins the branch-protection collection-failure
// path (re-raised #431 review thread): an unreadable protection listing is
// indistinguishable from a project that protects nothing, which is the
// exact violation branchMustBeProtected reports, so the control must
// abstain and its findings must be dropped rather than fire the loudest
// possible false positive.
func TestMarkFailedCollections(t *testing.T) {
	entries := []ControlEntry{{ControlName: controlBranchMustBeProtected}}

	t.Run("unread listing marks the control and drops its findings", func(t *testing.T) {
		r := &AnalysisResult{
			ProtectionData: &gitlab.GitlabProtectionAnalysisData{BranchProtectionsKnown: false},
			Findings: []opaengine.Finding{
				{Code: "ISSUE-501", Message: "branch main unprotected"},
				{Code: "ISSUE-401", Message: "unrelated finding survives"},
			},
		}
		r.MarkFailedCollections(entries)
		reason, marked := r.NotEvaluableReason(controlBranchMustBeProtected)
		if !marked || reason != ReasonCollectionFailed {
			t.Fatalf("want collection_failed mark, got (%q, %v)", reason, marked)
		}
		codes := map[string]bool{}
		for _, f := range r.Findings {
			codes[f.Code] = true
		}
		if codes["ISSUE-501"] {
			t.Fatal("the branch-protection finding must be dropped: it was computed over data never read")
		}
		if !codes["ISSUE-401"] {
			t.Fatal("unrelated findings must survive the drop")
		}
	})

	t.Run("a read listing marks nothing", func(t *testing.T) {
		r := &AnalysisResult{ProtectionData: &gitlab.GitlabProtectionAnalysisData{BranchProtectionsKnown: true}}
		r.MarkFailedCollections(entries)
		if _, marked := r.NotEvaluableReason(controlBranchMustBeProtected); marked {
			t.Fatal("a successfully read listing must not be marked")
		}
	})

	t.Run("a disabled control is skipped, not marked", func(t *testing.T) {
		r := &AnalysisResult{ProtectionData: &gitlab.GitlabProtectionAnalysisData{BranchProtectionsKnown: false}}
		r.MarkFailedCollections([]ControlEntry{{ControlName: controlBranchMustBeProtected, Skipped: true}})
		if _, marked := r.NotEvaluableReason(controlBranchMustBeProtected); marked {
			t.Fatal("a control the operator disabled was not unevaluated, it was turned off")
		}
	})

	t.Run("no protection data at all marks nothing here", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkFailedCollections(entries)
		if _, marked := r.NotEvaluableReason(controlBranchMustBeProtected); marked {
			t.Fatal("a collection that never ran is the other markers' concern, not this one's")
		}
	})
}

// TestComputeScoreForProfileSelectsTheFormula: "v3" still runs the
// per-code formula over the same findings, "v4" assembles paths first and
// runs the contextual formula over them. An unprotected default branch
// alone is a gate finding, not a path, so v4 must not read it as a
// Critical/E situation the way v3's per-code weights do.
func TestComputeScoreForProfileSelectsTheFormula(t *testing.T) {
	res := &AnalysisResult{
		Findings:  []opaengine.Finding{{Code: "ISSUE-501", Data: map[string]any{"branchName": "main"}}},
		Situation: &Situation{Exposure: "public", Jobs: map[string]JobSituation{}},
	}
	v3 := ComputeScoreForProfile("v3", res)
	v4 := ComputeScoreForProfile("v4", res)
	if v3.ProfileID != PlumberScoreProfileID || v3.Score != "E" {
		t.Errorf("v3 = %+v", v3)
	}
	if v4.ProfileID != PlumberScoreProfileIDV4 || v4.Score != "B" {
		t.Errorf("v4: an unprotected branch alone is a gate, not an E: %+v", v4)
	}
}

// Spec section 2, Points (withholding rules), invariant I3: a "v4"
// request over a run whose situation never evaluated must not hand out a
// fake-good score (every entry finding priced as cheap hygiene). It falls
// back to scoring-v3 and says so in result.Warnings, exactly once.
func TestComputeScoreForProfileV4FallsBackToV3WithoutASituation(t *testing.T) {
	res := &AnalysisResult{Findings: []opaengine.Finding{
		{Code: "ISSUE-701", Job: "release", Data: map[string]any{"uses": "some/action@v1"}},
	}}
	want := ComputePlumberScore(AggregateIssueCodeCounts(res))
	got := ComputeScoreForProfile("v4", res)
	if got.ProfileID != PlumberScoreProfileID || got.FinalPoints != want.FinalPoints || got.Score != want.Score {
		t.Fatalf("want a v3 fallback score, got %+v, want %+v", got, want)
	}
	n := 0
	for _, w := range res.Warnings {
		if w == "contextual score unavailable, scoring-v3 used" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want the fallback warning exactly once, got %v", res.Warnings)
	}
}

// The same fallback applies to the degraded empty situation (no jobs
// recorded while the pipeline itself has jobs), not only a nil one, and
// says so in Warnings exactly once, the same as the nil case.
func TestComputeScoreForProfileV4FallsBackOnADegradedEmptySituation(t *testing.T) {
	res := &AnalysisResult{
		Findings:  []opaengine.Finding{{Code: "ISSUE-701", Job: "release", Data: map[string]any{"uses": "some/action@v1"}}},
		Situation: &Situation{Exposure: ir.VisibilityUnknown, Jobs: map[string]JobSituation{}},
		Pipeline:  &ir.NormalizedPipeline{Jobs: []ir.Job{{Name: "release"}}},
	}
	got := ComputeScoreForProfile("v4", res)
	if got.ProfileID != PlumberScoreProfileID {
		t.Fatalf("want a v3 fallback on a degraded empty situation, got %+v", got)
	}
	n := 0
	for _, w := range res.Warnings {
		if w == "contextual score unavailable, scoring-v3 used" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want the fallback warning exactly once, got %v", res.Warnings)
	}
}

// A result whose Situation looks healthy (non-nil, with jobs) but
// whose Warnings already carry attachSituation's own "situation facts
// unavailable:" prefix must still fall back to v3, with the fallback
// warning appended once.
func TestComputeScoreForProfileV4FallsBackOnAPrefixWarning(t *testing.T) {
	res := &AnalysisResult{
		Findings:  []opaengine.Finding{{Code: "ISSUE-701", Job: "release", Data: map[string]any{"uses": "some/action@v1"}}},
		Situation: releaseSituation(ir.VisibilityPublic),
		Warnings:  []string{"situation facts unavailable: boom"},
	}
	got := ComputeScoreForProfile("v4", res)
	if got.ProfileID != PlumberScoreProfileID {
		t.Fatalf("want a v3 fallback on a prefix warning, got %+v", got)
	}
	n := 0
	for _, w := range res.Warnings {
		if w == "contextual score unavailable, scoring-v3 used" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want the fallback warning exactly once, got %v", res.Warnings)
	}
}

// A healthy situation (real jobs recorded) scores v4 normally, with no
// fallback warning.
func TestComputeScoreForProfileV4ScoresNormallyWithAHealthySituation(t *testing.T) {
	res := &AnalysisResult{
		Findings:  []opaengine.Finding{{Code: "ISSUE-701", Job: "release", Data: map[string]any{"uses": "some/action@v1"}}},
		Situation: releaseSituation(ir.VisibilityPublic),
	}
	got := ComputeScoreForProfile("v4", res)
	if got.ProfileID != PlumberScoreProfileIDV4 {
		t.Fatalf("want v4, got %+v", got)
	}
	for _, w := range res.Warnings {
		if w == "contextual score unavailable, scoring-v3 used" {
			t.Errorf("want no fallback warning on a healthy situation, got %v", res.Warnings)
		}
	}
}

// defaultGitHubConfig loads the embedded default configuration, the one a
// zero-config run evaluates.
func defaultGitHubConfig(t *testing.T) *configuration.PlumberConfig {
	t.Helper()
	pc, _, _, err := configuration.LoadPlumberConfigFromBytes(defaultconfig.Get(), "test-default")
	if err != nil {
		t.Fatalf("LoadPlumberConfigFromBytes: %v", err)
	}
	return pc
}

// releaseActionPipeline is a GitHub pipeline whose release job uses an
// unpinned action from an unauthorized owner and publishes with a secret:
// under the embedded default configuration it fires ISSUE-701 and
// ISSUE-713, and the situation evaluated over it gives them the path
// releaseSituation describes (mutable dependency, NPM_TOKEN, publishes).
func releaseActionPipeline() *ir.NormalizedPipeline {
	return &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
		Name: "release", WorkflowName: "release",
		Uses:    []ir.Action{{Uses: "some/action@v1"}},
		Scripts: []string{"npm publish --token ${{ secrets.NPM_TOKEN }}"},
	}}}
}

// releaseImagePipeline is releaseActionPipeline with the release job running
// in node:latest: the forbidden tag (ISSUE-102, registered Medium) anchors
// the image's path, which reaches Critical and which the dependency cap
// holds at Medium, the reference being only not pinned.
func releaseImagePipeline() *ir.NormalizedPipeline {
	p := releaseActionPipeline()
	p.Jobs[0].Image = &ir.Image{Name: "node", Tag: "latest"}
	return p
}

// In platform mode each policy is a run of its own: under scoring-v4 the
// per-policy score is the full v4 score (paths, situation facts, best
// fix) over that policy's own findings, and those findings carry their v4
// story (contextual severity, base severity, role, path ids), computed
// against that policy's paths, never the run's.
func TestReEvaluateForConfigV4ScoresAndAnnotatesThePolicysOwnRun(t *testing.T) {
	old := ScoreProfile
	ScoreProfile = "v4"
	defer func() { ScoreProfile = old }()

	pc := defaultGitHubConfig(t)
	conf := &configuration.Configuration{PlumberConfig: pc}
	result := &AnalysisResult{CiValid: true, GitHubPipeline: releaseImagePipeline()}
	scoped, score, ok := ReEvaluateForConfig(result, conf, "github", pc)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	if score.ProfileID != PlumberScoreProfileIDV4 {
		t.Fatalf("fixture drifted off v4: %+v", score)
	}
	if len(score.Paths) == 0 || score.Situation == "" {
		t.Fatalf("a per-policy v4 score carries its paths and situation, got paths=%d situation=%q", len(score.Paths), score.Situation)
	}
	if len(scoped.Paths) != len(score.Paths) {
		t.Errorf("scoped.Paths = %d, want the score's own %d", len(scoped.Paths), len(score.Paths))
	}
	var anchor *opaengine.Finding
	for i := range scoped.Findings {
		if scoped.Findings[i].Code == "ISSUE-102" {
			anchor = &scoped.Findings[i]
		}
	}
	if anchor == nil {
		t.Fatalf("fixture must produce ISSUE-102, got %+v", scoped.Findings)
	}
	if anchor.Data["baseSeverity"] != string(SeverityForCode("ISSUE-102")) {
		t.Errorf("baseSeverity = %v", anchor.Data["baseSeverity"])
	}
	if anchor.Severity != string(TierMedium) {
		t.Errorf("Severity = %q, want the contextual medium of its capped path", anchor.Severity)
	}
	if role, _ := anchor.Data["role"].(string); !strings.HasPrefix(role, "Entry of path ") {
		t.Errorf("role = %v", anchor.Data["role"])
	}
	if result.Findings != nil || result.Paths != nil {
		t.Errorf("the run's own result must stay untouched, got findings=%v paths=%v", result.Findings, result.Paths)
	}
}

// TestReEvaluateForConfigV4FallsBackToV3WhenTheSituationDegrades covers the
// gate at control/lanes.go's AnnotateFindingsV4 call: it reads the
// COMPUTED score.ProfileID, not the bare ScoreProfile variable, so a
// per-policy run requesting v4 whose own attachSituation degrades (the
// situation module fails to evaluate, the same seam
// TestEvaluateSituationSourceErrorDegrades uses) must fall back to the v3
// profile id and leave every scoped finding without baseSeverity or role.
// Every other v4 lanes test runs under a healthy situation, so this
// fallback path never ran before.
func TestReEvaluateForConfigV4FallsBackToV3WhenTheSituationDegrades(t *testing.T) {
	old := ScoreProfile
	ScoreProfile = "v4"
	defer func() { ScoreProfile = old }()

	withSituationSource(t, func() (string, error) {
		return "", fmt.Errorf("boom: situation module unavailable")
	})

	pc := defaultGitHubConfig(t)
	conf := &configuration.Configuration{PlumberConfig: pc}
	result := &AnalysisResult{CiValid: true, GitHubPipeline: releaseActionPipeline()}
	scoped, score, ok := ReEvaluateForConfig(result, conf, "github", pc)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	if score.ProfileID != PlumberScoreProfileID {
		t.Fatalf("a degraded per-policy situation must fall back to the v3 profile id, got %+v", score)
	}
	if len(scoped.Findings) == 0 {
		t.Fatal("fixture must still produce findings to exercise the fallback, got none")
	}
	for _, f := range scoped.Findings {
		if _, ok := f.Data["baseSeverity"]; ok {
			t.Errorf("%s carries baseSeverity on a v3 fallback score, want none", f.Code)
		}
		if _, ok := f.Data["role"]; ok {
			t.Errorf("%s carries role on a v3 fallback score, want none", f.Code)
		}
	}
}

// Under scoring-v4 a policy's findings are priced against the situation
// evaluated for that policy, never the run's. The situation reads no
// controls config today (its publish inventory is built in), so the facts
// agree across policies; what differs is the finding set. The run forbids
// "dev", so no ISSUE-102 lands on build; policy A forbids "latest"
// (ISSUE-102 fires, and its path reaches build's publish), policy B is the
// run's config again (no finding, no path).
func TestReEvaluateForConfigV4EvaluatesTheSituationUnderThePolicysConfig(t *testing.T) {
	old := ScoreProfile
	ScoreProfile = "v4"
	defer func() { ScoreProfile = old }()

	withConfig := func(tags ...string) *configuration.PlumberConfig {
		pc := defaultGitHubConfig(t)
		pc.GitHub.Controls.ContainerImageMustNotUseForbiddenTags.Tags = tags
		return pc
	}
	local, policyA, policyB := withConfig("dev"), withConfig("latest"), withConfig("dev")
	conf := &configuration.Configuration{PlumberConfig: local}
	pipeline := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub, Jobs: []ir.Job{{
		Name: "build", WorkflowName: "ci",
		Permissions: "read-all", // a publish can only come from the script
		Image:       &ir.Image{Name: "foo", Tag: "latest", Digest: "sha256:" + strings.Repeat("a", 64)},
		Scripts:     []string{"npm publish"},
	}}}
	result := &AnalysisResult{CiValid: true, GitHubPipeline: pipeline}
	attachSituation(logrus.NewEntry(logrus.New()), conf, "github", pipeline, result)

	_, scoreA, ok := ReEvaluateForConfig(result, conf, "github", policyA)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	_, scoreB, ok := ReEvaluateForConfig(result, conf, "github", policyB)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	var pathA *AttackPath
	for i := range scoreA.Paths {
		if scoreA.Paths[i].AnchorCode == "ISSUE-102" {
			pathA = &scoreA.Paths[i]
		}
	}
	if pathA == nil || pathA.Entry.Subject != "foo:latest" || pathA.ReachKind != "impact:publishes" {
		t.Errorf("policy A's ISSUE-102 must start a path on its own image reaching the publish impact, got %+v", scoreA.Paths)
	}
	for _, p := range scoreB.Paths {
		if p.AnchorCode == "ISSUE-102" {
			t.Errorf("policy B has no ISSUE-102, want no such path, got %+v", p)
		}
	}
}

// TestWithoutSituationWarnings pins withoutSituationWarnings' own
// filtering: the run's "situation facts unavailable: ..." prefix warning
// and its v3-fallback notice are both stripped, an unrelated warning
// survives, and a warning carrying neither shape is left untouched. A
// regression here (the wrong prefix string, or dropping the equality
// check against contextualScoreUnavailableWarning) would let a stale
// run-level warning ride into a per-policy result's own Warnings and
// force ComputeScoreForProfile("v4", ...) to fall back to scoring-v3
// even though that policy's own situation is healthy.
func TestWithoutSituationWarnings(t *testing.T) {
	in := []string{
		"situation facts unavailable: boom",
		contextualScoreUnavailableWarning,
		"keep me",
	}
	got := withoutSituationWarnings(in)
	if len(got) != 1 || got[0] != "keep me" {
		t.Fatalf("withoutSituationWarnings(%v) = %v, want only the unrelated warning kept", in, got)
	}
}

// TestReEvaluateForConfigV4DropsTheRunsStaleSituationWarning pins that a
// run whose own Warnings already carry a stale "situation facts
// unavailable:" notice (left over from evaluating under some OTHER
// policy's config, or from an earlier degraded attempt) does not poison
// this policy's own v4 result: ReEvaluateForConfig strips the run's
// situation warnings (control/lanes.go's withoutSituationWarnings) before
// attachSituation computes this policy's own, healthy situation and
// ComputeScoreForProfile scores it. If withoutSituationWarnings regressed
// and let the stale warning through, ComputeScoreForProfile would read
// its prefix and silently fall back every per-policy v4 result to
// scoring-v3, with nothing failing.
func TestReEvaluateForConfigV4DropsTheRunsStaleSituationWarning(t *testing.T) {
	old := ScoreProfile
	ScoreProfile = "v4"
	defer func() { ScoreProfile = old }()

	pc := defaultGitHubConfig(t)
	conf := &configuration.Configuration{PlumberConfig: pc}
	result := &AnalysisResult{
		CiValid:        true,
		GitHubPipeline: releaseActionPipeline(),
		Warnings:       []string{"situation facts unavailable: boom"},
	}
	scoped, score, ok := ReEvaluateForConfig(result, conf, "github", pc)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	if score.ProfileID != PlumberScoreProfileIDV4 {
		t.Fatalf("a stale run warning must not force a v3 fallback on a per-policy result with its own healthy situation, got %+v", score)
	}
	for _, w := range scoped.Warnings {
		if strings.HasPrefix(w, "situation facts unavailable:") || w == contextualScoreUnavailableWarning {
			t.Errorf("scoped.Warnings must not carry the run's stale situation warning, got %v", scoped.Warnings)
		}
	}
	if len(result.Warnings) != 1 || result.Warnings[0] != "situation facts unavailable: boom" {
		t.Errorf("the run's own Warnings must stay untouched, got %v", result.Warnings)
	}
}

// Under scoring-v3 a per-policy run writes nothing v4 onto its findings.
func TestReEvaluateForConfigV3AnnotatesNothing(t *testing.T) {
	old := ScoreProfile
	ScoreProfile = "v3"
	t.Cleanup(func() { ScoreProfile = old })
	pc := defaultGitHubConfig(t)
	conf := &configuration.Configuration{PlumberConfig: pc}
	result := &AnalysisResult{CiValid: true, GitHubPipeline: releaseActionPipeline(), Situation: releaseSituation(ir.VisibilityPublic)}
	scoped, score, ok := ReEvaluateForConfig(result, conf, "github", pc)
	if !ok {
		t.Fatal("want a re-evaluable result")
	}
	if score.ProfileID != PlumberScoreProfileID || score.Paths != nil || scoped.Paths != nil {
		t.Fatalf("want a plain v3 score with no paths, got %+v", score)
	}
	for _, f := range scoped.Findings {
		if _, ok := f.Data["baseSeverity"]; ok {
			t.Errorf("%s carries baseSeverity under v3", f.Code)
		}
	}
}

// The members lane follows the security-policy pattern: degraded says
// snapshot_lane_degraded, absent says lane_not_served, disabled says nothing.
func TestMembersLaneBookkeeping(t *testing.T) {
	entries := []ControlEntry{{ControlName: "numberOfProjectMembersMustRespectQuota"}}

	t.Run("a degraded members lane abstains with its reason", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "2", platform.DegradedFieldMembers))
		if r.NotEvaluable["numberOfProjectMembersMustRespectQuota"] != ReasonSnapshotLaneDegraded {
			t.Errorf("reason = %v, want %q", r.NotEvaluable, ReasonSnapshotLaneDegraded)
		}
	})

	t.Run("an absent members lane says lane_not_served", func(t *testing.T) {
		r := &AnalysisResult{}
		run := runWithDegraded(t, "2")
		run.Context.Snapshot.Data.Members = nil
		r.MarkDegradedSnapshotLanes(entries, run)
		if got := r.NotEvaluable["numberOfProjectMembersMustRespectQuota"]; got != ReasonLaneNotServed {
			t.Errorf("reason = %q, want %q", got, ReasonLaneNotServed)
		}
	})

	t.Run("a served members lane marks nothing", func(t *testing.T) {
		r := &AnalysisResult{}
		run := runWithDegraded(t, "2")
		run.Context.Snapshot.Data.Members = &platform.MemberCounts{Total: 3}
		r.MarkDegradedSnapshotLanes(entries, run)
		if _, marked := r.NotEvaluable["numberOfProjectMembersMustRespectQuota"]; marked {
			t.Errorf("a served lane must not be marked: %v", r.NotEvaluable)
		}
	})

	t.Run("an uncollected standalone lane says lane_not_collected", func(t *testing.T) {
		r := &AnalysisResult{}
		MarkUncollectedLanes(r, entries, configuration.ProviderGitLab)
		if got := r.NotEvaluable["numberOfProjectMembersMustRespectQuota"]; got != ReasonLaneNotCollected {
			t.Errorf("reason = %q, want %q", got, ReasonLaneNotCollected)
		}
	})
}

// A run whose local appliesTo names an undeclared capability does not hand that mark to a
// policy: each policy's own appliesTo decides whether its runner control is evaluable.
func TestReEvaluateForConfig_RunnerScope(t *testing.T) {
	on := true
	tests := map[string]struct {
		scope *configuration.RunnerRuleScope
		want  string
	}{
		"policy scope declared":   {},
		"policy scope undeclared": {scope: &configuration.RunnerRuleScope{Capabilities: []string{"code_signing"}}, want: ReasonCapabilityUndeclared},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			result := &AnalysisResult{CiValid: true, GitHubPipeline: &ir.NormalizedPipeline{
				Provider:              ir.ProviderGitHub,
				ProjectPath:           "grp/app",
				CapabilitiesAnnotated: true,
				DeclaredCapabilities:  []string{"secret_detection", "secrets_access"},
			}}
			result.MarkNotEvaluable(controlAuthorizedRunners, ReasonCapabilityUndeclared)
			policy := &configuration.PlumberConfig{Version: "2.0", GitHub: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
				JobsMustRunOnAuthorizedRunners: &configuration.AuthorizedRunnersControlConfig{Enabled: &on, AppliesTo: tc.scope, ForbidGithubOrGitlabHostedRunners: true},
			}}}
			conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{Version: "2.0"}}
			scoped, _, ok := ReEvaluateForConfig(result, conf, configuration.ProviderGitHub, policy)
			if !ok {
				t.Fatal("a result carrying a pipeline must be re-evaluable")
			}
			if got := scoped.NotEvaluable[controlAuthorizedRunners]; got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}
