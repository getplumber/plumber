package control

import (
	"sort"
	"strings"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// Per-control evaluation statuses. `passed` and `failed` mean the control
// genuinely evaluated (real data, real check); `skipped` means it never ran
// (disabled in .plumber.yaml or excluded via --controls/--skip-controls);
// `error` means it could not be trusted to have fully evaluated — an empty
// findings list in that state is "could not tell", not "compliant".
const (
	StatusPassed  = "passed"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
	StatusError   = "error"
)

// degradedReasonIsBranchProtection classifies a DegradedReasons entry as
// the branch-protection fetch failure. Both providers build their reason
// string from degradedReasonBranchProtectionPrefix (degraded.go /
// task.go), so the prefix is the stable classifier.
func degradedReasonIsBranchProtection(reason string) bool {
	return strings.HasPrefix(reason, degradedReasonBranchProtectionPrefix)
}

// degradedReasonIsVariables classifies a DegradedReasons entry as the
// settings-variable fetch failure. Carved out the same way as branch
// protection so a variables network failure does not flip every unrelated
// CI-file control to error — only the two variable controls report it (via
// their VariablesData.Known check below).
func degradedReasonIsVariables(reason string) bool {
	return strings.HasPrefix(reason, degradedReasonVariablesPrefix)
}

// degradedReasonIsSecurityPolicy classifies a DegradedReasons entry as the
// security-policy-linkage fetch failure, so it taints only ISSUE-601 rather
// than every CI-file control (task.go builds the string from the prefix).
func degradedReasonIsSecurityPolicy(reason string) bool {
	return strings.HasPrefix(reason, degradedReasonSecurityPolicyPrefix)
}

// degradedReasonIsTagProtection classifies a DegradedReasons entry as the
// tag protection fetch failure, so it taints only tagMustBeProtected.
func degradedReasonIsTagProtection(reason string) bool {
	return strings.HasPrefix(reason, degradedReasonTagProtectionPrefix)
}

// degradedReasonIsMembers classifies a DegradedReasons entry as the project
// members fetch failure, so it taints only ISSUE-507 (through its
// MembersData.Known check) rather than every CI-file control.
func degradedReasonIsMembers(reason string) bool {
	return strings.HasPrefix(reason, degradedReasonMembersPrefix)
}

// StatusFor derives a control's evaluation status for a run.
//
// Order matters: findings trump degradation — when a control found real
// violations, `failed` is accurate and actionable regardless of whether
// the run was complete. The `error` state only guards the opposite case:
// an EMPTY findings list that cannot be trusted, because the control had
// nothing real to evaluate (missing/invalid CI config) or its data
// collection failed mid-run. Presenting that as `passed` is the silent
// false-green this field exists to eliminate (#220, and the "how do I
// tell passed from not-evaluated" integration feedback on #353).
//
// branchMustBeProtected is the one repo-level control: it evaluates
// against the provider's protection API, not the CI configuration, so
// CiMissing/CiValid do not apply to it — only its own collection
// signals do (a failed protection fetch, or protection details a token
// scope could not read). Every other control reads the CI configuration
// and inherits the CI-level signals.
//
// Run-wide Warnings ("could not verify" messages, e.g. a skipped
// known-CVE lookup) deliberately do NOT flip a control to error in this
// version: they are surfaced separately in every output and gated by
// --fail-warnings. Folding them in per-control would require parsing
// which control each warning string belongs to.
func StatusFor(e ControlEntry, result *AnalysisResult, findingCount int) string {
	if e.Skipped {
		return StatusSkipped
	}
	// A control whose own data lane could not feed it is not evaluable in
	// EITHER direction, so this is checked before the findings count.
	//
	// The tempting rule is "findings still win, a violation on partial data
	// is still a violation" — true when the missing data is a subset, and
	// wrong here. A lane can supply a field that is present but WRONG
	// rather than absent: without include attribution every job pulled in
	// by a component reads as project-authored, and its upstream
	// `when: never` reads as project-side tampering. Those findings are
	// fabricated, so they are dropped from the result entirely
	// (DropNotEvaluableFindings) and this status is what remains.
	if result != nil {
		if _, ok := result.NotEvaluable[e.ControlName]; ok {
			return StatusError
		}
	}
	if findingCount > 0 {
		return StatusFailed
	}
	if result == nil {
		return StatusPassed
	}
	if e.ControlName == "branchMustBeProtected" {
		for _, r := range result.DegradedReasons {
			if degradedReasonIsBranchProtection(r) {
				return StatusError
			}
		}
		if result.GitHubStats != nil {
			// GitHub run (GitHubStats is always set on that path). The
			// protection enrichment runs independently of workflows, and
			// any fetch error surfaces as a degraded reason (caught
			// above); the remaining partial mode is a token whose scope
			// could read the branch list but not the protection details.
			if result.GitHubStats.BranchesProtectionDetailsUnknown > 0 {
				return StatusError
			}
			return StatusPassed
		}
		// GitLab run: ProtectionData is only set after the protection
		// collection actually ran and succeeded (task.go). It stays nil
		// on every early-return path (limited analysis, collection
		// network failures) and on ANY protection-fetch error —
		// including non-network ones (401/403), which leave no degraded
		// reason at all. A nil here means the control never truly
		// evaluated: zero branches, rego abstained, and an empty
		// findings list that must not read as a pass.
		if result.ProtectionData == nil {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "mergeRequestApprovalRulesMustRequireMinimumApprovals" || e.ControlName == "mergeRequestApprovalRulesMustCoverAllProtectedBranches" {
		// Approval-rule controls evaluate the project's merge-request approval
		// rules, not the CI file, so the CiMissing / CiValid check below does
		// not apply. The rules are authoritative only when the protection
		// collection ran and the approvals listing was read (ProtectionData
		// set, MRApprovalRulesKnown=true). A nil ProtectionData (the collection
		// never ran, or a genuine 401 aborted it) or MRApprovalRulesKnown=false
		// (a 403/404 the collector tolerated) means the control never truly
		// evaluated: an empty findings list here must not read as a pass.
		if result.ProtectionData == nil || !result.ProtectionData.MRApprovalRulesKnown {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "cicdVariablesMustBeProtected" || e.ControlName == "cicdVariablesMustBeMasked" {
		// Settings-variable controls are independent of the CI file: they
		// evaluate the project's settings variables, not the pipeline, so
		// the CiMissing / CiValid check below does not apply. The listing
		// is authoritative only when the collection ran and succeeded
		// (VariablesData set, Known=true). A nil VariablesData (the
		// control's collection never ran) or Known=false (a 401/403 from a
		// token that cannot read variables) means the control never truly
		// evaluated: an empty findings list here must not read as a pass.
		if result.VariablesData == nil || !result.VariablesData.Known {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "mergeRequestApprovalSettingsMustBeCompliant" {
		// Same settings-level reasoning as the approval-rule controls above,
		// with the settings' own Known signal: the fetch leaves
		// MRApprovalSettings nil on a 401/403 (a token without scope), and a
		// nil ProtectionData means the collection never ran — either way the
		// control never truly evaluated, so an empty findings list must not
		// read as a pass.
		if result.ProtectionData == nil || result.ProtectionData.MRApprovalSettings == nil {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "mergeRequestSettingsMustBeCompliant" {
		// Same reasoning again, on the project-settings payload this control
		// reads. It evaluates Settings > Merge requests, not the CI file, so
		// the CiMissing / CiValid check below does not apply. A nil
		// ProtectionData (the collection never ran, or an error on any of its
		// endpoints aborted it) or a nil MRSettings (the project fetch itself
		// failed) means the control never saw data: an empty findings list
		// here must not read as a pass.
		if result.ProtectionData == nil || result.ProtectionData.MRSettings == nil {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "numberOfProjectMembersMustRespectQuota" {
		// A settings control on the member listing, not the CI file, so the
		// CiMissing / CiValid check below does not apply. The counts are
		// authoritative only when the collection ran and the listing was read
		// (MembersData set, Known=true). nil (never ran) or Known=false (a
		// 403/404, the page cap, a degraded snapshot lane) means the control
		// never truly evaluated: an empty findings list must not read as a pass.
		if result.MembersData == nil || !result.MembersData.Known {
			return StatusError
		}
		return StatusPassed
	}
	if e.ControlName == "projectMustHaveSecurityPolicySource" {
		// Reached only with zero findings (a finding returned Failed above). The
		// linkage is read over its own API surface; when it could not be read
		// authoritatively (401/403 or the field is unavailable) the control never
		// truly evaluated and must not read as a pass.
		if result.SecurityPolicyEvaluable {
			return StatusPassed
		}
		return StatusError
	}
	if e.ControlName == controlTagMustBeProtected {
		// Reached only with zero findings. Like the branch control it reads
		// the provider's API, not the CI file, so CiMissing / CiValid do not
		// apply. A failed fetch, or rules and tags this token could not read
		// (Known false), or no collection at all (platform mode on GitLab)
		// means the control never truly evaluated.
		for _, r := range result.DegradedReasons {
			if degradedReasonIsTagProtection(r) {
				return StatusError
			}
		}
		if tp := result.evaluatedPipeline().TagProtectionOrNil(); tp == nil || !tp.Known {
			return StatusError
		}
		return StatusPassed
	}
	if result.CiMissing || !result.CiValid {
		return StatusError
	}
	for _, r := range result.DegradedReasons {
		if degradedReasonIsNestedActions(r) {
			if nestedActionControls[e.ControlName] {
				return StatusError
			}
			continue
		}
		if !degradedReasonIsBranchProtection(r) && !degradedReasonIsVariables(r) && !degradedReasonIsSecurityPolicy(r) && !degradedReasonIsTagProtection(r) && !degradedReasonIsMembers(r) && !degradedReasonIsPolicyFailure(r) {
			return StatusError
		}
	}
	return StatusPassed
}

// nestedActionControls are the controls whose rules read the jobs' uses
// entries: the ones a nested resolution stopped at its budget leaves
// incomplete (spec 2026-10-16 R3, degraded for the action controls).
var nestedActionControls = map[string]bool{
	"actionsMustBePinnedByCommitSha":               true,
	"githubActionMustComeFromAuthorizedSources":    true,
	"actionsMustNotBeArchived":                     true,
	"actionsMustNotCarryKnownCVEs":                 true,
	"actionRefsMustExistUpstream":                  true,
	"actionPinCommentsMustMatchSha":                true,
	"actionPinsMustNotBeStale":                     true,
	"externalRefsMustNotCollide":                   true,
	"actionsMustNotDuplicateRunnerBuiltins":        true,
	"actionsMustNotExecuteMutableRemoteCode":       true,
	"workflowLockfileMustListReferences":           true,
	"checkoutMustNotPersistCredentials":            true,
	"pullRequestTargetMustNotCheckoutHead":         true,
	"publishWorkflowsMustUseOidcTrustedPublishing": true,
	"workflowMustIncludeRequiredActions":           true,
	"releaseWorkflowsMustSignArtefacts":            true,
	"repositoriesMustRunSAST":                      true,
	"githubAppTokensMustBeRevokedOnExit":           true,
	"workflowMustNotUseKnownMisfeatures":           true,
	"workflowMustNotUseDangerousTriggers":          true,
}

// EvaluatedControlCount counts the entries whose StatusFor is passed or
// failed: a run or a policy that evaluated nothing real has no basis for a
// score, and skipped, lane-missing and not_evaluable controls (including the
// config_required case, #459) are exactly the statuses that mean "nothing
// real happened here" (platform decision row 45). Findings not attributed to
// any entry's control name are read as zero for that entry, matching every
// other StatusFor caller in this package.
func EvaluatedControlCount(entries []ControlEntry, result *AnalysisResult) int {
	var findings []opaengine.Finding
	if result != nil {
		findings = result.Findings
	}
	findingsByControl := FindingsByControl(findings)
	n := 0
	for _, e := range entries {
		switch StatusFor(e, result, len(findingsByControl[e.ControlName])) {
		case StatusPassed, StatusFailed:
			n++
		}
	}
	return n
}

// CodesForControl returns every ISSUE code registered to a control name,
// sorted for deterministic output. Empty for an unknown control name.
func CodesForControl(controlName string) []ErrorCode {
	var out []ErrorCode
	for code, info := range errorCodeRegistry {
		if info.ControlName == controlName {
			out = append(out, code)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
