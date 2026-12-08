package cmd

import (
	"fmt"
	"testing"

	"github.com/getplumber/plumber/control"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
)

// TestMRApprovalRulesJSONBlocks locks the results.json detail blocks for the
// two GitLab merge-request approval-rule controls (ISSUE-502/504). Before the
// per-control wiring, buildLegacyResult would return ("", nil) and the blocks
// would be dropped entirely — a dashboard would see the score deficit in
// plumberScore.codeLosses with no per-control detail. Mirrors the GitHub
// TestPullRequestTargetHeadCheckoutJSONBlock, the guard for the same bug class.
func TestMRApprovalRulesJSONBlocks(t *testing.T) {
	result := &control.AnalysisResult{CiValid: true}

	// ISSUE-502: minimum-approvals — one failing rule, keyed on the stable ID.
	minEntry := control.ControlEntry{
		DisplayName: "MR approval rules must require a minimum number of approvals",
		ControlName: "mergeRequestApprovalRulesMustRequireMinimumApprovals",
	}
	minFindings := []opaengine.Finding{{
		Code: "ISSUE-502",
		Data: map[string]any{
			"approvalRuleId":       "42",
			"ruleName":             "Security",
			"approvalsRequired":    1,
			"minApprovalsRequired": 2,
		},
	}}

	name, block := buildLegacyResult(minEntry, result, nil, minFindings)
	if name != "mrApprovalRulesMinApprovalsResult" {
		t.Fatalf("502 block name = %q, want mrApprovalRulesMinApprovalsResult (dispatch dropped the block)", name)
	}
	m, ok := block.(map[string]any)
	if !ok {
		t.Fatalf("502 block is %T, want map[string]any", block)
	}
	issues, ok := m["issues"].([]map[string]any)
	if !ok || len(issues) != 1 {
		t.Fatalf("502 issues = %v, want exactly 1 entry", m["issues"])
	}
	if issues[0]["code"] != "ISSUE-502" {
		t.Errorf("502 issue code = %v, want ISSUE-502", issues[0]["code"])
	}
	// The rule identity (approvalRuleId) must survive into the issue block, so a
	// platform can group the finding across runs; the renameable name is data.
	if issues[0]["approvalRuleId"] != "42" {
		t.Errorf("502 issue must carry approvalRuleId=42, got %v", issues[0]["approvalRuleId"])
	}
	if metrics, ok := m["metrics"].(map[string]any); !ok || metrics["rulesBelowMinimum"] != 1 {
		t.Errorf("502 metrics.rulesBelowMinimum = %v, want 1", m["metrics"])
	}

	// ISSUE-504: cover-all — singleton finding.
	coverEntry := control.ControlEntry{
		DisplayName: "MR approval rules must cover all protected branches",
		ControlName: "mergeRequestApprovalRulesMustCoverAllProtectedBranches",
	}
	coverFindings := []opaengine.Finding{{
		Code: "ISSUE-504",
		Data: map[string]any{"totalRules": 2},
	}}

	name, block = buildLegacyResult(coverEntry, result, nil, coverFindings)
	if name != "mrApprovalRulesCoverAllBranchesResult" {
		t.Fatalf("504 block name = %q, want mrApprovalRulesCoverAllBranchesResult (dispatch dropped the block)", name)
	}
	m, ok = block.(map[string]any)
	if !ok {
		t.Fatalf("504 block is %T, want map[string]any", block)
	}
	if issues, ok := m["issues"].([]map[string]any); !ok || len(issues) != 1 || issues[0]["code"] != "ISSUE-504" {
		t.Fatalf("504 issues = %v, want exactly 1 ISSUE-504 entry", m["issues"])
	}
	if metrics, ok := m["metrics"].(map[string]any); !ok || metrics["allProtectedBranchesRuleMissing"] != 1 {
		t.Errorf("504 metrics.allProtectedBranchesRuleMissing = %v, want 1", m["metrics"])
	}

	// A clean run (no findings) still returns a block, with an empty issues list
	// — the control is present and evaluated, not absent.
	if _, clean := buildLegacyResult(minEntry, result, nil, nil); clean == nil {
		t.Errorf("502 clean run returned a nil block; the control must still appear")
	}
}

// TestMRApprovalSettingsJSONBlock locks the results.json detail block for the
// GitLab merge-request approval-settings control (ISSUE-503): the dispatch
// must route it (an unrouted control's block is dropped entirely) and the
// deviation detail must survive into the issue entry.
func TestMRApprovalSettingsJSONBlock(t *testing.T) {
	result := &control.AnalysisResult{CiValid: true}
	entry := control.ControlEntry{
		DisplayName: "MR approval settings must be compliant",
		ControlName: "mergeRequestApprovalSettingsMustBeCompliant",
	}
	findings := []opaengine.Finding{{
		Code: "ISSUE-503",
		Data: map[string]any{
			"deviatingSettings":         []any{"preventApprovalByAuthor", "requireReAuthToApprove"},
			"behaviorWhenCommitIsAdded": "keep_approvals",
		},
	}}

	name, block := buildLegacyResult(entry, result, nil, findings)
	if name != "mrApprovalSettingsResult" {
		t.Fatalf("503 block name = %q, want mrApprovalSettingsResult (dispatch dropped the block)", name)
	}
	m, ok := block.(map[string]any)
	if !ok {
		t.Fatalf("503 block is %T, want map[string]any", block)
	}
	issues, ok := m["issues"].([]map[string]any)
	if !ok || len(issues) != 1 {
		t.Fatalf("503 issues = %v, want exactly 1 entry (singleton)", m["issues"])
	}
	if issues[0]["code"] != "ISSUE-503" {
		t.Errorf("503 issue code = %v, want ISSUE-503", issues[0]["code"])
	}
	// The deviation list is the actionable payload: a consumer must see WHICH
	// settings fell short, not just that something did.
	devs, ok := issues[0]["deviatingSettings"].([]any)
	if !ok || len(devs) != 2 {
		t.Errorf("503 issue must carry the deviatingSettings list, got %v", issues[0]["deviatingSettings"])
	}
	if metrics, ok := m["metrics"].(map[string]any); !ok || metrics["hasNonCompliantSettings"] != 1 {
		t.Errorf("503 metrics.hasNonCompliantSettings = %v, want 1", m["metrics"])
	}

	// A clean run still returns a block: present and evaluated, not absent.
	if _, clean := buildLegacyResult(entry, result, nil, nil); clean == nil {
		t.Errorf("503 clean run returned a nil block; the control must still appear")
	}
}

// TestMRApprovalRulesTierCaveatJSON pins the structured Premium/Ultimate caveat
// stamped onto the approval-rule blocks when the run flagged the ambiguous
// zero-rules case (GitLab Free returns an empty list). It must attach only to
// the two approval-rule controls, and only when the run set the flag.
func TestMRApprovalRulesTierCaveatJSON(t *testing.T) {
	flagged := &control.AnalysisResult{CiValid: true, ApprovalRulesTierCaveat: true}
	approval := control.ControlEntry{ControlName: "mergeRequestApprovalRulesMustCoverAllProtectedBranches"}

	block := _withControlMeta(map[string]any{"issues": []map[string]any{}}, approval, flagged, 0)
	m := block.(map[string]any)
	tc, ok := m["tierCaveat"].(map[string]any)
	if !ok {
		t.Fatalf("expected a tierCaveat on the approval-rule block, got %v", m)
	}
	if tc["reason"] != "no-approval-rules-returned" || tc["requiresTier"] != "premium_or_ultimate" {
		t.Errorf("tierCaveat shape mismatch: %v", tc)
	}

	// A non-approval control must NOT get the caveat, even when the flag is set.
	other := _withControlMeta(map[string]any{}, control.ControlEntry{ControlName: "branchMustBeProtected"}, flagged, 0)
	if _, present := other.(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat leaked onto a non-approval control")
	}

	// Flag not set (rules were present, or a premium project): no caveat.
	clean := &control.AnalysisResult{CiValid: true}
	if _, present := _withControlMeta(map[string]any{}, approval, clean, 0).(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat present when the run did not flag it")
	}
}

// TestMRApprovalSettingsTierCaveatJSON pins the structured Premium/Ultimate
// caveat stamped onto the ISSUE-503 block when the run flagged the all-settings-
// false case (the GitLab Free signature). It must attach only to the
// approval-settings control, and only when the run set the flag.
func TestMRApprovalSettingsTierCaveatJSON(t *testing.T) {
	flagged := &control.AnalysisResult{CiValid: true, MRApprovalSettingsTierCaveat: true}
	settings := control.ControlEntry{ControlName: "mergeRequestApprovalSettingsMustBeCompliant"}

	block := _withControlMeta(map[string]any{"issues": []map[string]any{}}, settings, flagged, 1)
	m := block.(map[string]any)
	tc, ok := m["tierCaveat"].(map[string]any)
	if !ok {
		t.Fatalf("expected a tierCaveat on the approval-settings block, got %v", m)
	}
	if tc["reason"] != "no-approval-protections" || tc["requiresTier"] != "premium_or_ultimate" {
		t.Errorf("tierCaveat shape mismatch: %v", tc)
	}

	// The rules flag must NOT stamp the settings caveat, and vice versa.
	rulesFlagged := &control.AnalysisResult{CiValid: true, ApprovalRulesTierCaveat: true}
	if _, present := _withControlMeta(map[string]any{}, settings, rulesFlagged, 1).(map[string]any)["tierCaveat"]; present {
		t.Errorf("rules caveat flag must not stamp the settings block")
	}

	// A non-settings control must NOT get the caveat, even when the flag is set.
	other := _withControlMeta(map[string]any{}, control.ControlEntry{ControlName: "branchMustBeProtected"}, flagged, 0)
	if _, present := other.(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat leaked onto a non-settings control")
	}

	// Flag not set (a paid project with a real misconfiguration): no caveat.
	clean := &control.AnalysisResult{CiValid: true}
	if _, present := _withControlMeta(map[string]any{}, settings, clean, 1).(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat present when the run did not flag it")
	}
}

// TestMRSettingsPremiumCaveatJSON pins the ISSUE-506 tierCaveat: when the run
// flagged Premium expectations the project can't satisfy, the block carries the
// offending field list. It attaches only to the MR-settings control and only
// when the field list is non-empty.
func TestMRSettingsPremiumCaveatJSON(t *testing.T) {
	flagged := &control.AnalysisResult{CiValid: true, MRSettingsPremiumCaveatFields: []string{"mergePipelinesEnabled"}}
	settings := control.ControlEntry{ControlName: "mergeRequestSettingsMustBeCompliant"}

	block := _withControlMeta(map[string]any{"issues": []map[string]any{}}, settings, flagged, 1)
	m := block.(map[string]any)
	tc, ok := m["tierCaveat"].(map[string]any)
	if !ok {
		t.Fatalf("expected a tierCaveat on the MR-settings block, got %v", m)
	}
	if tc["reason"] != "premium-settings-expected-on" || tc["requiresTier"] != "premium_or_ultimate" {
		t.Errorf("tierCaveat shape mismatch: %v", tc)
	}
	fields, _ := tc["fields"].([]string)
	if len(fields) != 1 || fields[0] != "mergePipelinesEnabled" {
		t.Errorf("tierCaveat must carry the offending fields, got %v", tc["fields"])
	}

	// A non-MR-settings control must NOT get the caveat, even when the flag is set.
	other := _withControlMeta(map[string]any{}, control.ControlEntry{ControlName: "branchMustBeProtected"}, flagged, 0)
	if _, present := other.(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat leaked onto a non-MR-settings control")
	}

	// Empty field list (a Free-satisfiable config): no caveat.
	clean := &control.AnalysisResult{CiValid: true}
	if _, present := _withControlMeta(map[string]any{}, settings, clean, 1).(map[string]any)["tierCaveat"]; present {
		t.Errorf("tierCaveat present when no premium field was flagged")
	}
}

// TestMRSettingsJSONBlock is the ISSUE-506 twin of TestMRApprovalSettingsJSONBlock.
// buildLegacyResult routes each control name to its JSON block; an unrouted
// control falls through to `return "", nil` and its block is dropped from
// results.json entirely, silently, with every other test still green. This pins
// the route, the block name external consumers parse, and the deviation payload.
func TestMRSettingsJSONBlock(t *testing.T) {
	result := &control.AnalysisResult{CiValid: true}
	entry := control.ControlEntry{
		DisplayName: "MR settings must be compliant",
		ControlName: "mergeRequestSettingsMustBeCompliant",
	}
	findings := []opaengine.Finding{{
		Code: "ISSUE-506",
		Data: map[string]any{
			"deviatingSettings": []any{"mergeMethod", "mergePipelinesEnabled"},
		},
	}}

	name, block := buildLegacyResult(entry, result, nil, findings)
	if name != "mrSettingsResult" {
		t.Fatalf("506 block name = %q, want mrSettingsResult (dispatch dropped the block)", name)
	}
	m, ok := block.(map[string]any)
	if !ok {
		t.Fatalf("506 block is %T, want map[string]any", block)
	}
	issues, ok := m["issues"].([]map[string]any)
	if !ok || len(issues) != 1 {
		t.Fatalf("506 issues = %v, want exactly 1 entry (singleton)", m["issues"])
	}
	if issues[0]["code"] != "ISSUE-506" {
		t.Errorf("506 issue code = %v, want ISSUE-506", issues[0]["code"])
	}
	// The deviation list is the actionable payload: a consumer must see WHICH
	// settings fell short, not merely that the control failed.
	if _, ok := issues[0]["deviatingSettings"]; !ok {
		t.Errorf("506 issue lost deviatingSettings; got keys %v", issues[0])
	}
	metrics, ok := m["metrics"].(map[string]any)
	if !ok {
		t.Fatalf("506 metrics is %T, want map[string]any", m["metrics"])
	}
	if metrics["hasNonCompliantSettings"] != 1 {
		t.Errorf("506 hasNonCompliantSettings = %v, want 1", metrics["hasNonCompliantSettings"])
	}

	// A clean run must still emit the block: consumers key off its presence,
	// and a missing block is indistinguishable from a control that never ran.
	cleanName, cleanBlock := buildLegacyResult(entry, result, nil, nil)
	if cleanName != "mrSettingsResult" || cleanBlock == nil {
		t.Fatalf("clean run: name=%q block=%v, want mrSettingsResult with a non-nil block", cleanName, cleanBlock)
	}
}

// TestAuthorizedSourcesJSONBlocks locks the results.json detail blocks of
// componentMustComeFromAuthorizedSources (ISSUE-414) and
// functionMustComeFromAuthorizedSources (ISSUE-415). Without their dispatch
// case buildLegacyResult returned ("", nil): --output and the CI
// component's plumber-report.json carried the score loss but no finding.
func TestAuthorizedSourcesJSONBlocks(t *testing.T) {
	result := &control.AnalysisResult{
		CiValid: true,
		Pipeline: &ir.NormalizedPipeline{
			Includes: []ir.Include{
				{Kind: "component", Source: "gitlab.com/my-group/c/c"},
				{Kind: "component", Source: "gitlab.com/evil/c/c"},
				{Kind: "project", Source: "my-group/templates"},
			},
			Jobs: []ir.Job{
				{Name: "a", Functions: []ir.Function{
					{Ref: "registry.gitlab.com/my-group/x/echo:1", Kind: "oci"},
					{Ref: "gitlab.com/evil/fn@v1", Kind: "git", Deprecated: true},
				}},
				{Name: "b", Functions: []ir.Function{{Ref: "./local", Kind: "local"}}},
			},
		},
	}

	cases := []struct {
		control  string
		key      string
		findings []opaengine.Finding
		metrics  map[string]int
		wantJob  bool
	}{
		{
			control:  "componentMustComeFromAuthorizedSources",
			key:      "componentAuthorizedSourcesResult",
			findings: []opaengine.Finding{{Code: "ISSUE-414", Data: map[string]any{"componentPath": "gitlab.com/evil/c/c"}}},
			metrics:  map[string]int{"total": 2, "authorized": 1, "unauthorized": 1},
		},
		{
			control:  "functionMustComeFromAuthorizedSources",
			key:      "functionAuthorizedSourcesResult",
			findings: []opaengine.Finding{{Code: "ISSUE-415", Job: "a", Data: map[string]any{"link": "gitlab.com/evil/fn@v1"}}},
			metrics:  map[string]int{"total": 3, "authorized": 2, "unauthorized": 1, "deprecated": 1},
			wantJob:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.control, func(t *testing.T) {
			name, block := buildLegacyResult(control.ControlEntry{ControlName: tc.control}, result, nil, tc.findings)
			if name != tc.key {
				t.Fatalf("block name = %q, want %q (dispatch dropped the block)", name, tc.key)
			}
			m, ok := block.(map[string]any)
			if !ok {
				t.Fatalf("block is %T, want map[string]any", block)
			}
			issues, ok := m["issues"].([]map[string]any)
			if !ok || len(issues) != 1 || issues[0]["code"] != tc.findings[0].Code {
				t.Fatalf("issues = %v, want exactly 1 %s entry", m["issues"], tc.findings[0].Code)
			}
			if _, hasJob := issues[0]["job"]; hasJob != tc.wantJob {
				t.Errorf("issue job field present = %v, want %v (%v)", hasJob, tc.wantJob, issues[0])
			}
			metrics, ok := m["metrics"].(map[string]any)
			if !ok {
				t.Fatalf("metrics = %v, want a map", m["metrics"])
			}
			for k, want := range tc.metrics {
				if metrics[k] != want {
					t.Errorf("metrics.%s = %v, want %d", k, metrics[k], want)
				}
			}
		})
	}
}

// TestTagProtectionJSONBlock locks the tagMustBeProtected (ISSUE-510)
// results.json block on both providers. An unrouted control falls through
// to ("", nil) and its block silently leaves results.json; the metrics
// must also come from whichever pipeline carries the collection and stay
// 0 when the provider could not be read.
func TestTagProtectionJSONBlock(t *testing.T) {
	entry := control.ControlEntry{DisplayName: "Tag pattern must be protected", ControlName: "tagMustBeProtected"}
	findings := []opaengine.Finding{{
		Code: "ISSUE-510",
		Data: map[string]any{"tagPattern": "v*", "missingProtections": []any{"update", "deletion", "creation"}},
	}}
	known := func() *ir.TagProtection {
		return &ir.TagProtection{
			Known: true,
			Rules: []ir.TagProtectionRule{{ID: "1"}, {ID: "2"}},
			Tags:  []string{"v1", "v2", "v3"},
		}
	}
	cases := map[string]struct {
		build  func(*control.AnalysisResult, []opaengine.Finding) (string, any)
		result func(*ir.TagProtection) *control.AnalysisResult
	}{
		"gitlab": {
			build: func(r *control.AnalysisResult, f []opaengine.Finding) (string, any) {
				return buildLegacyResult(entry, r, nil, f)
			},
			result: func(tp *ir.TagProtection) *control.AnalysisResult {
				return &control.AnalysisResult{CiValid: true, Pipeline: &ir.NormalizedPipeline{TagProtection: tp}}
			},
		},
		"github": {
			build: func(r *control.AnalysisResult, f []opaengine.Finding) (string, any) {
				return buildLegacyResultGitHub(entry, r, nil, f)
			},
			result: func(tp *ir.TagProtection) *control.AnalysisResult {
				return &control.AnalysisResult{CiValid: true, GitHubPipeline: &ir.NormalizedPipeline{TagProtection: tp}}
			},
		},
	}
	for provider, tc := range cases {
		t.Run(provider, func(t *testing.T) {
			name, block := tc.build(tc.result(known()), findings)
			if name != "tagProtectionResult" {
				t.Fatalf("block name = %q, want tagProtectionResult (dispatch dropped the block)", name)
			}
			m, ok := block.(map[string]any)
			if !ok {
				t.Fatalf("block is %T, want map[string]any", block)
			}
			issues, ok := m["issues"].([]map[string]any)
			if !ok || len(issues) != 1 || issues[0]["code"] != "ISSUE-510" {
				t.Fatalf("issues = %v, want the one ISSUE-510 finding", m["issues"])
			}
			if issues[0]["tagPattern"] != "v*" {
				t.Errorf("issue lost tagPattern; got keys %v", issues[0])
			}
			metrics := m["metrics"].(map[string]any)
			if metrics["unprotectedTagPatterns"] != 1 || metrics["tagRules"] != 2 || metrics["tagsChecked"] != 3 {
				t.Errorf("metrics = %v, want 1 unprotected pattern, 2 rules, 3 tags", metrics)
			}

			// An unreadable collection reports no counts.
			_, unknownBlock := tc.build(tc.result(&ir.TagProtection{Known: false, Tags: []string{"v1"}}), findings)
			um := unknownBlock.(map[string]any)["metrics"].(map[string]any)
			if um["tagRules"] != 0 || um["tagsChecked"] != 0 {
				t.Errorf("unknown collection metrics = %v, want tagRules and tagsChecked at 0", um)
			}

			// A clean run still emits the block: a missing block reads as a
			// control that never ran.
			cleanName, cleanBlock := tc.build(tc.result(known()), nil)
			if cleanName != "tagProtectionResult" || cleanBlock == nil {
				t.Fatalf("clean run: name=%q block=%v, want tagProtectionResult with a non-nil block", cleanName, cleanBlock)
			}
		})
	}
}

// TestProjectMemberQuotaJSONBlock is the ISSUE-507 twin of
// TestMRSettingsJSONBlock: it pins the dispatch route, the legacy block name
// external consumers parse, and the metrics/issues shape for the member
// quota control.
func TestProjectMemberQuotaJSONBlock(t *testing.T) {
	result := &control.AnalysisResult{
		MembersData: &gitlab.GitlabMembersAnalysisData{
			Known:  true,
			Counts: gitlab.MemberCounts{Owners: 4, Maintainers: 1, Developers: 2, Total: 9},
		},
	}
	entry := control.ControlEntry{
		DisplayName: "Number of project members must respect a quota",
		ControlName: "numberOfProjectMembersMustRespectQuota",
	}
	findings := []opaengine.Finding{{
		Code:    "ISSUE-507",
		Message: "The project has 4 owners, above the quota maximum of 3.",
		Data: map[string]any{
			"role":          "owner",
			"currentCount":  4,
			"authorizedMax": 3,
		},
	}}

	name, block := buildLegacyResult(entry, result, nil, findings)
	if name != "projectMemberQuotaResult" {
		t.Fatalf("507 block name = %q, want projectMemberQuotaResult (dispatch dropped the block)", name)
	}
	m, ok := block.(map[string]any)
	if !ok {
		t.Fatalf("507 block is %T, want map[string]any", block)
	}
	issues, ok := m["issues"].([]map[string]any)
	if !ok || len(issues) != 1 {
		t.Fatalf("507 issues = %v, want exactly 1 entry", m["issues"])
	}
	if issues[0]["code"] != "ISSUE-507" {
		t.Errorf("507 issue code = %v, want ISSUE-507", issues[0]["code"])
	}
	if issues[0]["role"] != "owner" {
		t.Errorf("507 issue role = %v, want owner", issues[0]["role"])
	}
	if fmt.Sprint(issues[0]["currentCount"]) != "4" {
		t.Errorf("507 issue currentCount = %v, want 4", issues[0]["currentCount"])
	}
	if fmt.Sprint(issues[0]["authorizedMax"]) != "3" {
		t.Errorf("507 issue authorizedMax = %v, want 3", issues[0]["authorizedMax"])
	}
	if _, present := issues[0]["authorizedMin"]; present {
		t.Errorf("507 issue authorizedMin must be absent, got %v", issues[0]["authorizedMin"])
	}
	metrics, ok := m["metrics"].(map[string]any)
	if !ok {
		t.Fatalf("507 metrics is %T, want map[string]any", m["metrics"])
	}
	if metrics["rolesOutOfQuota"] != 1 || metrics["owners"] != 4 || metrics["total"] != 9 {
		t.Fatalf("507 metrics = %v", metrics)
	}
	if metrics["maintainers"] != 1 {
		t.Errorf("507 metrics maintainers = %v, want 1 (got %v)", metrics["maintainers"], metrics)
	}
	if metrics["developers"] != 2 {
		t.Errorf("507 metrics developers = %v, want 2 (got %v)", metrics["developers"], metrics)
	}

	// The listing was not read (nil MembersData): the count metrics must be
	// absent, not zeroed, so a consumer cannot mistake "not evaluated" for a
	// clean project.
	unreadableName, unreadableBlock := buildLegacyResult(entry, &control.AnalysisResult{}, nil, nil)
	if unreadableName != "projectMemberQuotaResult" {
		t.Fatalf("507 unreadable: name=%q, want projectMemberQuotaResult", unreadableName)
	}
	um, ok := unreadableBlock.(map[string]any)
	if !ok {
		t.Fatalf("507 unreadable block is %T, want map[string]any", unreadableBlock)
	}
	umetrics := um["metrics"].(map[string]any)
	if _, present := umetrics["owners"]; present {
		t.Errorf("507 unreadable metrics must omit counts, got %v", umetrics)
	}
	// rolesOutOfQuota: 0 would read as a clean project when the listing was
	// never read (a 403, the page cap), so it is omitted with the counts.
	if _, present := umetrics["rolesOutOfQuota"]; present {
		t.Errorf("507 unreadable metrics must omit rolesOutOfQuota, got %v", umetrics)
	}
	notKnown := &control.AnalysisResult{MembersData: &gitlab.GitlabMembersAnalysisData{Known: false}}
	_, nkBlock := buildLegacyResult(entry, notKnown, nil, nil)
	if _, present := nkBlock.(map[string]any)["metrics"].(map[string]any)["rolesOutOfQuota"]; present {
		t.Errorf("507 with Known=false must omit rolesOutOfQuota")
	}
}
