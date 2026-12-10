package control

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/repofs"
	"github.com/getplumber/plumber/policies"
	"github.com/getplumber/plumber/utils"
	"github.com/sirupsen/logrus"
)

// maxLocalCIConfigBytes bounds a local .gitlab-ci.yml read from the analyzed
// repository, whose size is not trusted.
const maxLocalCIConfigBytes = 2 << 20 // 2 MiB

// opaEvaluateTimeout bounds a single Rego/OPA evaluation. Policy evaluation
// over a normal pipeline is sub-second; this ceiling only exists so a
// pathologically large attacker-supplied pipeline/config cannot pin the scan
// process on CPU indefinitely. On timeout the evaluation errors and the
// provider's controls abstain, exactly like any other engine failure.
const opaEvaluateTimeout = 2 * time.Minute

// controlBranchMustBeProtected is the sole .plumber.yaml control key
// the task flow still references directly — to decide whether to fetch
// branch-protection metadata from the GitLab API before invoking the
// Rego engine. Every other control is config-driven end-to-end through
// the catalog in catalog.go.
const controlBranchMustBeProtected = "branchMustBeProtected"
const controlMutableRemoteExec = "actionsMustNotExecuteMutableRemoteCode"
const controlWorkflowsMustBeValid = "workflowsMustBeValid"
const controlMRApprovalRulesMinApprovals = "mergeRequestApprovalRulesMustRequireMinimumApprovals"
const controlMRApprovalRulesCoverAllBranches = "mergeRequestApprovalRulesMustCoverAllProtectedBranches"
const controlMRApprovalSettings = "mergeRequestApprovalSettingsMustBeCompliant"
const controlMRSettings = "mergeRequestSettingsMustBeCompliant"
const controlProjectMemberQuota = "numberOfProjectMembersMustRespectQuota"

// mrApprovalRuleControlEnabled reports whether either merge-request
// approval-rule control (ISSUE-502/504) is active for this run. Both read the
// approval rules the GitLab protection collection fetches, so that collection
// must run when either is enabled even if branchMustBeProtected is not.
func mrApprovalRuleControlEnabled(conf *configuration.Configuration) bool {
	if c := conf.PlumberConfig.GetMergeRequestApprovalRulesMustRequireMinimumApprovalsConfig(); c != nil && c.IsEnabled() && shouldRunControl(controlMRApprovalRulesMinApprovals, conf) {
		return true
	}
	if c := conf.PlumberConfig.GetMergeRequestApprovalRulesMustCoverAllProtectedBranchesConfig(); c != nil && c.IsEnabled() && shouldRunControl(controlMRApprovalRulesCoverAllBranches, conf) {
		return true
	}
	return false
}

// approvalRulesReturnedNone reports whether the protection collection ran and
// the GitLab approvals API returned zero rules — the ambiguous case where the
// project is either on GitLab Free (feature unavailable, the API 200-empties)
// or on Premium/Ultimate with no rules configured. The renderers surface a
// Premium/Ultimate caveat for it via AnalysisResult.ApprovalRulesTierCaveat.
func approvalRulesReturnedNone(protectionData *gitlab.GitlabProtectionAnalysisData) bool {
	return protectionData != nil && protectionData.MRApprovalRulesKnown &&
		len(protectionData.MRApprovalRules) == 0
}

// approvalRulesTierCaveatApplies reports whether to surface the Premium/Ultimate
// caveat: an approval-rule control ran (mrApprovalRuleControlEnabled) AND the
// approvals API returned zero rules (approvalRulesReturnedNone). The enabled
// guard is load-bearing — a branch-protection-only run on a zero-rules project
// satisfies approvalRulesReturnedNone but must NOT show the caveat.
func approvalRulesTierCaveatApplies(conf *configuration.Configuration, protectionData *gitlab.GitlabProtectionAnalysisData) bool {
	return mrApprovalRuleControlEnabled(conf) && approvalRulesReturnedNone(protectionData)
}

// mrApprovalSettingsHasNoProtections reports whether the protection collection
// read the project's approval settings and NONE of them are locked down — the
// fully-unlocked state a GitLab Free project returns, where the feature does not
// exist and the approvals API 200-defaults every protection off. Unlike the
// approval RULES case (a 200-empty list), the settings API gives no other tier
// signal, so "no protection in effect" is the only heuristic available.
//
// The author field has INVERTED polarity: MergeRequestsAuthorApproval == true
// means authors CAN approve (no protection), so unlocked wants it true while the
// other five flags must be false. The check is deliberately conservative: any
// single protection active proves the project CAN lock a setting down (so it is
// on a paid tier) and suppresses the caveat.
func mrApprovalSettingsHasNoProtections(protectionData *gitlab.GitlabProtectionAnalysisData) bool {
	if protectionData == nil || protectionData.MRApprovalSettings == nil {
		return false
	}
	s := protectionData.MRApprovalSettings
	return s.MergeRequestsAuthorApproval && // authors CAN approve == not locked down
		!s.MergeRequestsDisableCommittersApproval &&
		!s.DisableOverridingApproversPerMergeRequest &&
		!s.RequirePasswordToApprove &&
		!s.ResetApprovalsOnPush &&
		!s.SelectiveCodeOwnerRemovals
}

// mrApprovalSettingsTierCaveatApplies reports whether to surface the
// Premium/Ultimate caveat for the approval-settings control (ISSUE-503): the
// control ran (mrApprovalSettingsControlEnabled) AND the project has no approval
// protection in effect (mrApprovalSettingsHasNoProtections), the tell-tale
// GitLab-Free signature. The enabled guard is load-bearing the same way it is
// for the rules caveat — a run that never turned this control on must not show
// the caveat.
func mrApprovalSettingsTierCaveatApplies(conf *configuration.Configuration, protectionData *gitlab.GitlabProtectionAnalysisData) bool {
	return mrApprovalSettingsControlEnabled(conf) && mrApprovalSettingsHasNoProtections(protectionData)
}

// mrApprovalSettingsControlEnabled reports whether the merge-request
// approval-settings control (ISSUE-503) is active for this run. It reads the
// approval settings the GitLab protection collection fetches, so that
// collection must run when it is enabled even if no other protection control
// is.
func mrApprovalSettingsControlEnabled(conf *configuration.Configuration) bool {
	c := conf.PlumberConfig.GetMergeRequestApprovalSettingsMustBeCompliantConfig()
	return c != nil && c.IsEnabled() && shouldRunControl(controlMRApprovalSettings, conf)
}

// mrSettingsControlEnabled reports whether the merge-request settings control
// (ISSUE-506) is active for this run. It reads the project MR settings the
// GitLab protection collection fetches, so that collection must run when it is
// enabled even if no other protection control is.
func mrSettingsControlEnabled(conf *configuration.Configuration) bool {
	c := conf.PlumberConfig.GetMergeRequestSettingsMustBeCompliantConfig()
	return c != nil && c.IsEnabled() && shouldRunControl(controlMRSettings, conf)
}

// omitUnreadMergeGates drops from the engine configuration the merge gate
// expectations (pipelinesMustSucceed, allThreadsMustBeResolved) the project's
// settings did not carry: the projection holds a false nobody read, and the
// rule compares only the keys it finds, so the eight settings that were read
// keep their real deviations and the finding never names an unread gate. The
// control is marked not evaluable afterwards, only when nothing deviates
// (markMergeGatesGap). This is the single placement both the run-level and the
// per-policy evaluation go through.
func omitUnreadMergeGates(engineCfg map[string]any, pipeline *ir.NormalizedPipeline) {
	if pipeline == nil || pipeline.MRSettings == nil || len(pipeline.MRSettings.UnreadGates) == 0 {
		return
	}
	entry, ok := engineCfg["mergeRequestSettingsMustBeCompliant"].(map[string]any)
	if !ok {
		return
	}
	for _, key := range pipeline.MRSettings.UnreadGates {
		delete(entry, key)
	}
}

// mrSettingsPremiumFieldsNeedingUpgrade returns the Premium/Ultimate MR-setting
// expectations that read as OFF while the config expects them ON (merge trains,
// merged-results pipelines). These features require a paid tier and the project
// payload carries no tier signal, so an OFF read is ambiguous: a Free project
// that cannot enable them, or a paid project that simply left them off. An
// expectation of false is satisfiable on any tier and never appears here. The
// renderers turn this into a CONDITIONAL caveat next to ISSUE-506 (disable the
// expectation on Free; enable the feature on a paid tier) rather than asserting
// which tier the project is on, since the API cannot tell us.
func mrSettingsPremiumFieldsNeedingUpgrade(conf *configuration.Configuration, protectionData *gitlab.GitlabProtectionAnalysisData) []string {
	if !mrSettingsControlEnabled(conf) || protectionData == nil || protectionData.MRSettings == nil {
		return nil
	}
	c := conf.PlumberConfig.GetMergeRequestSettingsMustBeCompliantConfig()
	s := protectionData.MRSettings
	var fields []string
	if c.MergePipelinesEnabled != nil && *c.MergePipelinesEnabled && !s.MergePipelinesEnabled {
		fields = append(fields, "mergePipelinesEnabled")
	}
	if c.MergeTrainsEnabled != nil && *c.MergeTrainsEnabled && !s.MergeTrainsEnabled {
		fields = append(fields, "mergeTrainsEnabled")
	}
	return fields
}

const controlSecurityPolicy = "projectMustHaveSecurityPolicySource"

// controlTagMustBeProtected is referenced directly to decide whether to
// collect the tag protection rules and tag names (ISSUE-510) before
// invoking the Rego engine. The collection reads no control field, so a
// plain gate is enough: there is no per-policy scope to merge.
const controlTagMustBeProtected = "tagMustBeProtected"

// tagProtectionControlEnabledFor returns the gate reporting whether
// tagMustBeProtected is active on provider for a configuration, for
// anyCollectionConfig.
func tagProtectionControlEnabledFor(provider string) func(*configuration.Configuration) bool {
	return func(conf *configuration.Configuration) bool {
		if conf == nil || conf.PlumberConfig == nil {
			return false
		}
		c := conf.PlumberConfig.ControlsFor(provider).TagMustBeProtected
		return c != nil && c.IsEnabled() && shouldRunControl(controlTagMustBeProtected, conf)
	}
}

// securityPolicyControlEnabled reports whether the security-policy-project
// linkage control (ISSUE-601) is active for this run. Its linkage is read by
// its own GraphQL collection, independent of the REST protection endpoints, so
// this does NOT imply the protection collection has to run.
func securityPolicyControlEnabled(conf *configuration.Configuration) bool {
	if conf == nil || conf.PlumberConfig == nil {
		return false
	}
	c := conf.PlumberConfig.GetProjectMustHaveSecurityPolicySourceConfig()
	return c != nil && c.IsEnabled() && shouldRunControl(controlSecurityPolicy, conf)
}

// projectMemberQuotaControlEnabled reports whether the member quota control
// (ISSUE-507) is active for this run, which is what gates the members
// collection: a run with the control off makes no members request at all.
func projectMemberQuotaControlEnabled(conf *configuration.Configuration) bool {
	if conf == nil || conf.PlumberConfig == nil {
		return false
	}
	c := conf.PlumberConfig.GetNumberOfProjectMembersMustRespectQuotaConfig()
	return c != nil && c.IsEnabled() && shouldRunControl(controlProjectMemberQuota, conf)
}

// projectMemberQuotaHasBound reports whether the control is active AND has at
// least one bound set. Enabled with no bound asserts nothing (config_required),
// so a listing of up to 20 pages would be fetched for a verdict that cannot
// exist: the fetch is gated on this, the lane marking on the wider gate above.
func projectMemberQuotaHasBound(conf *configuration.Configuration) bool {
	return projectMemberQuotaControlEnabled(conf) &&
		!configuration.IsUnconfigured(conf.PlumberConfig, configuration.ProviderGitLab, controlProjectMemberQuota)
}

// protectionDataNeeded reports whether any control needs the GitLab protection
// collection this run: branchMustBeProtected, either approval-rule control, the
// approval-settings control, or the MR-settings control (they all read the one
// GitlabProtectionAnalysisData). The security-policy control is deliberately
// absent: it has its own GraphQL collection, so it must not be able to force
// these REST fetches, nor be blocked when they fail.
func protectionDataNeeded(conf *configuration.Configuration) bool {
	if shouldRunControl(controlBranchMustBeProtected, conf) {
		if cfg := conf.PlumberConfig.GetBranchMustBeProtectedConfig(); cfg != nil && cfg.IsEnabled() {
			return true
		}
	}
	return mrApprovalRuleControlEnabled(conf) || mrApprovalSettingsControlEnabled(conf) ||
		mrSettingsControlEnabled(conf)
}

// controlCicdVariablesMustBeProtected / ...Masked are the two .plumber.yaml
// control keys the task flow references directly, to decide whether to fetch
// the project's settings-variable listing (an extra API call) before invoking
// the Rego engine. Both share one collector (CollectGitlabVariables).
const controlCicdVariablesMustBeProtected = "cicdVariablesMustBeProtected"
const controlCicdVariablesMustBeMasked = "cicdVariablesMustBeMasked"

// cicdVariableControlEnabled reports whether either settings-variable control
// is active for this run, so the variable listing is fetched only when a
// control needs it.
func cicdVariableControlEnabled(conf *configuration.Configuration) bool {
	if p := conf.PlumberConfig.GetCicdVariablesMustBeProtectedConfig(); p != nil && p.IsEnabled() && shouldRunControl(controlCicdVariablesMustBeProtected, conf) {
		return true
	}
	if m := conf.PlumberConfig.GetCicdVariablesMustBeMaskedConfig(); m != nil && m.IsEnabled() && shouldRunControl(controlCicdVariablesMustBeMasked, conf) {
		return true
	}
	return false
}

// securityPolicyTierCaveatApplies reports whether to surface the conditional
// Ultimate caveat for ISSUE-601: the control ran, the linkage was read
// authoritatively, and NO policy project is linked — the tier-ambiguous case
// (a non-Ultimate project cannot link one, but an Ultimate project may simply
// have left it unset). A wrong-project-linked read is a real misconfiguration
// on a paid tier, not a tier caveat, and a non-authoritative read is
// not-evaluable, so neither triggers it.
func securityPolicyTierCaveatApplies(conf *configuration.Configuration, data *gitlab.SecurityPolicyData) bool {
	if !securityPolicyControlEnabled(conf) || data == nil || !data.Known {
		return false
	}
	return data.Project == nil
}

// shouldScanMutableExec reports whether the collector should fetch and
// scan action source for actionsMustNotExecuteMutableRemoteCode
// (ISSUE-714/715). The scan is expensive (up to ~7 sequential HTTP
// requests per unique action), so it runs only when the control is
// actually active: not benched in code, enabled in .plumber.yaml, and
// not excluded by --controls / --skip-controls. When false the collector
// skips the fetch entirely, so disabling the control removes its
// scan-time and rate-limit cost — not just its findings.
func shouldScanMutableExec(conf *configuration.Configuration) bool {
	if conf == nil || conf.PlumberConfig == nil {
		return false
	}
	if configuration.IsBenched("github", controlMutableRemoteExec) {
		return false
	}
	cfg := conf.PlumberConfig.ControlsFor("github").ActionsMustNotExecuteMutableRemoteCode
	if cfg == nil || !cfg.IsEnabled() {
		return false
	}
	return shouldRunControl(controlMutableRemoteExec, conf)
}

// workflowsMustBeValidActive reports whether workflowsMustBeValid is
// active for this run: enabled in .plumber.yaml (a control absent from
// the loaded config, or an explicit enabled: false, both read as not
// enabled by EnabledOnlyControlConfig.IsEnabled) and not excluded by
// --controls / --skip-controls. When it is not active, an invalid
// workflow file is not reported as a finding, so the collector must
// fold it back into the degraded-collection path instead of letting it
// vanish silently (#517 fix round 1, Important 1): an invalid file is
// either a finding or a degraded cause, never neither.
func workflowsMustBeValidActive(conf *configuration.Configuration) bool {
	if conf == nil || conf.PlumberConfig == nil {
		return false
	}
	cfg := conf.PlumberConfig.ControlsFor("github").WorkflowsMustBeValid
	if cfg == nil || !cfg.IsEnabled() {
		return false
	}
	return shouldRunControl(controlWorkflowsMustBeValid, conf)
}

// shouldRunControl applies --controls / --skip-controls filtering for a control.
// If --controls is set, only listed controls are eligible.
// Then --skip-controls removes controls from that eligible set.
// Normally the CLI will not allow setting both --controls and --skip-controls together
func shouldRunControl(controlName string, conf *configuration.Configuration) bool {
	if conf == nil {
		return true
	}

	// If --controls is set, only listed controls should run
	if len(conf.ControlsFilter) > 0 {
		found := false
		for _, name := range conf.ControlsFilter {
			if name == controlName {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// If --skip-controls is set, listed controls should not run
	for _, name := range conf.SkipControlsFilter {
		if name == controlName {
			return false
		}
	}

	return true
}

// reportProgress calls the optional progress callback if configured.
func reportProgress(conf *configuration.Configuration, step int, message string) {
	if conf.ProgressFunc != nil {
		conf.ProgressFunc(step, analysisStepCount, message)
	}
}

// clearProgressLine clears the spinner line before writing direct stderr output.
func clearProgressLine(conf *configuration.Configuration) {
	if conf.ProgressFunc != nil {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
}

// analysisStepCount is the total number of progress steps reported during analysis.
const analysisStepCount = 18

// applyGitLabVisibility copies the project visibility GitLab already reported
// onto the pipeline. A nil project means no project at all, which reads as
// unknown; in platform mode the project comes from the CI environment
// (ProjectFromCIEnvironment), whose Visibility is read from
// $CI_PROJECT_VISIBILITY, not from an API fetch.
func applyGitLabVisibility(pipeline *ir.NormalizedPipeline, project *gitlab.Project) {
	if project == nil {
		pipeline.Visibility = ir.VisibilityUnknown
		return
	}
	pipeline.Visibility = ir.NormalizeVisibility(project.Visibility)
}

// applyGitLabRegistryHost sets the container registry host the scanned
// project's GitLab Function OCI references are trusted on. It is the host of
// the image prefix GitLab reported for the project; when there is none (the
// registry is disabled, or platform mode built the project from the CI
// environment without an API call) it is derived from the configured
// instance URL as registry.<instance host>, GitLab's default layout. It is
// never read from CI_TEMPLATE_REGISTRY_HOST / CI_REGISTRY: the first points
// at registry.gitlab.com on a self-managed instance, and the scanned
// pipeline can redefine either to its own registry. A wrong derived guess
// only withholds trust (false positives), it never grants any.
func applyGitLabRegistryHost(pipeline *ir.NormalizedPipeline, project *gitlab.Project, gitlabURL string) {
	if project != nil {
		if prefix := strings.TrimSpace(project.ContainerRegistryImagePrefix); prefix != "" {
			host, _, _ := strings.Cut(prefix, "/")
			pipeline.RegistryHost = strings.ToLower(host)
			return
		}
	}
	if instanceHost := gitlabInstanceHost(gitlabURL); instanceHost != "" {
		pipeline.RegistryHost = "registry." + instanceHost
	}
}

// collectGitLabTagProtection reads the tag protection for
// tagMustBeProtected when its lane is collected. A platform run reads the
// snapshot's tag_protection lane and never asks GitLab (a job token cannot
// list the protected tags); a missing or degraded lane returns nil and the
// lane markers (MarkDegradedSnapshotLanes) say which it was. Otherwise nil
// means not fetched. A failed read returns Known=false: a network failure
// also degrades the run, a permission failure only leaves the control not
// evaluated (markTagProtectionGap).
func collectGitLabTagProtection(l *logrus.Entry, conf *configuration.Configuration, result *AnalysisResult) *gitlab.GitlabTagProtectionData {
	if !anyCollectionConfig(conf, tagProtectionControlEnabledFor(configuration.ProviderGitLab)) {
		return nil
	}
	result.markLaneCollected(laneGitLabTagProtection)
	if conf.PlatformRun.Engaged() {
		if fromSnapshot, served := gitlab.TagProtectionFromSnapshot(conf.PlatformRun); served {
			return fromSnapshot
		}
		return nil
	}
	tagData, err := gitlab.CollectGitlabTagProtection(conf.ProjectPath, conf.GitlabToken, conf)
	if err != nil {
		if isNetworkError(err) {
			// Same split as the other collectors: a network failure degrades
			// the run, a permission failure leaves the control not evaluated.
			markDegraded(result, degradedReasonTagProtectionPrefix+" (network or timeout)")
		}
		l.WithError(err).Warn("Tag protection could not be read; tagMustBeProtected will report not evaluated")
	}
	return tagData
}

// gitlabCheckoutIsAnalyzed reports whether the local checkout holds the
// analyzed project at the analyzed ref, so files can be read from disk:
// a plain local run (no --branch), or a platform run whose checkout is at
// the analyzed ref. --branch in a local run names another ref, which the
// working tree does not hold.
func gitlabCheckoutIsAnalyzed(conf *configuration.Configuration) bool {
	useCheckoutInPlatformMode := conf.PlatformRun.Engaged() &&
		conf.CheckoutIsAnalyzedProject &&
		gitlab.CheckoutIsAtRef(conf.Branch)
	return useCheckoutInPlatformMode || (conf.Branch == "" && conf.IsLocalProject)
}

// attachMemberQuotaOnly is what an early return (a limited analysis, a failed
// image collection) leaves of the member quota control: its collected data on
// the result and its own finding, nothing else. The control reads the member
// listing, never the pipeline, so it is the one verdict such a run can still
// give; every other control stays unevaluated as before. The rule runs on a
// pipeline holding only the member counts, and only this control's findings
// are kept, so no other rule's reading of an empty pipeline can leak in.
func attachMemberQuotaOnly(l *logrus.Entry, conf *configuration.Configuration, project *gitlab.Project, membersData *gitlab.GitlabMembersAnalysisData, result *AnalysisResult) {
	result.MembersData = membersData
	// A control the run does not cover (disabled, or filtered out by
	// --controls / --skip-controls) gets no reason: its members were never
	// collected, and marking it would report a failed collection nobody asked for.
	if !projectMemberQuotaControlEnabled(conf) {
		return
	}
	// Enabled with no bound asserts nothing, whether or not the counts were
	// read (a served platform lane reads them regardless): config_required,
	// the mark MarkUnconfiguredControls gives at the end of a full run, which
	// this early return never reaches.
	if configuration.IsUnconfigured(conf.PlumberConfig, configuration.ProviderGitLab, controlProjectMemberQuota) {
		result.MarkNotEvaluable(controlProjectMemberQuota, ReasonConfigRequired)
		return
	}
	if membersData == nil || !membersData.Known {
		markMemberQuotaUnread(conf, result)
		return
	}
	pipeline := gitlab.ToNormalizedPipeline(conf.ProjectPath, project.DefaultBranch, project.CiConfPath, nil, nil, nil, nil, nil, membersData)
	findings, failures := evaluatePolicies(l, conf, "gitlab", pipeline)
	// Only the failures this verdict depends on: a module that declares this
	// control (narrowed to it, so a module shared with another control marks
	// only this one) and engine-wide failures that name no control. Another
	// control's failing module says nothing about a pipeline it never saw.
	var own []policyFailure
	for _, f := range failures {
		if len(f.Controls) == 0 {
			own = append(own, f)
			continue
		}
		for _, c := range f.Controls {
			if c == controlProjectMemberQuota {
				f.Controls = []string{controlProjectMemberQuota}
				own = append(own, f)
				break
			}
		}
	}
	applyPolicyFailures(result, own)
	for _, f := range findings {
		if info := LookupCode(ErrorCode(f.Code)); info != nil && info.ControlName == controlProjectMemberQuota {
			result.Findings = append(result.Findings, f)
		}
	}
}

// markMemberQuotaUnread gives the member quota control a not-evaluable reason
// when its counts were not read and nothing recorded why. A reason already on
// the result stands (first reason wins: a standalone unread listing is marked
// by the collection block). In an engaged platform run the reason is the one
// the full path gives for the same situation: MarkDegradedSnapshotLanes (the
// markPlatformLaneGaps mechanism, which this early return never reaches),
// scoped to this one control so no other control's status changes. Anything
// that mechanism does not name is a collection that did not complete.
func markMemberQuotaUnread(conf *configuration.Configuration, result *AnalysisResult) {
	if _, marked := result.NotEvaluable[controlProjectMemberQuota]; marked {
		return
	}
	if conf.PlatformRun.Engaged() {
		var own []ControlEntry
		for _, e := range GitLabControls(conf.PlumberConfig) {
			if e.ControlName == controlProjectMemberQuota {
				own = append(own, e)
			}
		}
		result.MarkDegradedSnapshotLanes(own, conf.PlatformRun)
	}
	result.MarkNotEvaluable(controlProjectMemberQuota, ReasonCollectionFailed)
}

// DecidedOffPipeline reports whether the named control got its verdict on a
// run whose CI configuration was unusable, without reading the pipeline: the
// member quota control, once its member counts were read or a not-evaluable
// reason was recorded for it. A summary that lists every control as skipped
// on such a run exempts exactly these, so the verdict is not hidden.
func (r *AnalysisResult) DecidedOffPipeline(controlName string) bool {
	if r == nil || controlName != controlProjectMemberQuota {
		return false
	}
	if _, marked := r.NotEvaluable[controlName]; marked {
		return true
	}
	return r.MembersData != nil && r.MembersData.Known
}

// runRegoEngine invokes the experimental Rego/OPA rule engine on the
// GitLab collector outputs and returns the aggregated findings. The
// legacy Go controls always run and remain authoritative until parity
// is reached (see phases 2+). On any failure the returned slice is nil
// and the error is logged at Warn level so the overall analysis still
// completes. The one error returned is a mise file that cannot be read
// (scanPackageManagers), which stops the run.
func runRegoEngine(
	l *logrus.Entry,
	conf *configuration.Configuration,
	project *gitlab.Project,
	originData *gitlab.GitlabPipelineOriginData,
	imageData *gitlab.GitlabPipelineImageData,
	protectionData *gitlab.GitlabProtectionAnalysisData,
	variablesData *gitlab.GitlabVariablesAnalysisData,
	securityPolicyData *gitlab.SecurityPolicyData,
	tagData *gitlab.GitlabTagProtectionData,
	membersData *gitlab.GitlabMembersAnalysisData,
	result *AnalysisResult,
) ([]opaengine.Finding, error) {
	pipeline := gitlab.ToNormalizedPipeline(
		conf.ProjectPath,
		project.DefaultBranch,
		project.CiConfPath,
		originData,
		imageData,
		protectionData,
		variablesData,
		securityPolicyData,
		membersData,
	)
	applyGitLabVisibility(pipeline, project)
	applyGitLabRegistryHost(pipeline, project, conf.GitlabURL)
	pipeline.TagProtection = gitlab.BuildTagProtection(tagData)
	// The checkout holds the analyzed ref: read it from disk. Otherwise
	// read the project at the analyzed commit through the API.
	src := packageSource{root: conf.GitRepoRoot}
	if !gitlabCheckoutIsAnalyzed(conf) {
		ref := gitlabMiseRef(project, result)
		src = packageSource{remote: func() (repofs.Source, error) { return newGitLabRemoteFiles(conf, ref) }}
	}
	if err := scanPackageManagers(pipeline, conf, src); err != nil {
		return nil, err
	}
	// Retained so a later per-policy evaluation can re-run the rules over the
	// SAME collected data under a different policy's parameters, without
	// re-collecting anything from the git host.
	if result != nil {
		result.Pipeline = pipeline
	}
	findings, failures := evaluatePolicies(l, conf, "gitlab", pipeline)
	applyPolicyFailures(result, failures)
	attachSituation(l, conf, "gitlab", pipeline, result)
	return findings, nil
}

// attachSituation runs the situation facts module on pipeline with the same
// Rego config the controls themselves see (buildEngineConfig over the
// provider's ControlsConfig) and records the result on result.Situation.
// EvaluateSituation never fails the run: on error result.Situation still
// holds the empty, unknown-exposure value and the error is logged at Warn
// and recorded as a warning on the result, never a fake verdict (I3).
func attachSituation(l *logrus.Entry, conf *configuration.Configuration, provider string, pipeline *ir.NormalizedPipeline, result *AnalysisResult) {
	if result == nil {
		return
	}
	controls := conf.PlumberConfig.ControlsFor(provider)
	ctx, cancel := context.WithTimeout(context.Background(), opaEvaluateTimeout)
	defer cancel()
	sit, err := EvaluateSituation(ctx, pipeline, engineConfigFor(conf.PlumberConfig, controls, conf.GitlabURL))
	result.Situation = sit
	// A finding on a job no outsider can make run anchors no path: it is
	// priced as an individual finding, downgraded, with the note.
	markGatedFindings(result.Findings, sit)
	markEventPolicyNotes(result.Findings, pipeline)
	if err != nil {
		l.WithError(err).Warn("situation facts unavailable")
		result.Warnings = append(result.Warnings, "situation facts unavailable: "+err.Error())
	}
}

// evaluatePolicies loads the embedded Rego policies and evaluates them
// against pipeline. The provider argument selects which per-provider
// ControlsConfig under conf.PlumberConfig is fed to the policies (and
// used to filter findings via the provider's enabledControls
// allowlist). conf.ControlsFilter / conf.SkipControlsFilter further
// restrict which controls' findings reach the caller. Callers pass
// "gitlab" or "github". Anything else returns no findings.
//
// A policy module that fails to evaluate is returned as a policyFailure with
// the controls it declares, while the other modules' findings come back as
// usual (#489); the caller hands the failures to applyPolicyFailures so the
// run is degraded instead of reading as clean.
// policyFS is the filesystem the embedded policies are loaded from; a test
// seam so a deliberately broken module can be added next to the real ones.
var policyFS fs.FS = policies.FS

func evaluatePolicies(l *logrus.Entry, conf *configuration.Configuration, provider string, pipeline *ir.NormalizedPipeline) ([]opaengine.Finding, []policyFailure) {
	// Empty (non-nil) so the eventual JSON output marshals an empty
	// findings array as `[]`, not `null` — `null` makes downstream
	// jq pipelines like `.findings[]` blow up on a clean run.
	empty := []opaengine.Finding{}
	// --no-controls: the user asked for no controls, so nothing is loaded
	// and nothing is evaluated. A run that evaluates nothing is a run no
	// policy can break.
	if conf.NoControls {
		l.WithField("provider", provider).Info("Control evaluation disabled (--no-controls)")
		return empty, nil
	}
	// The jobs' capabilities are part of the rules' input (input.pipeline.jobs[].capabilities):
	// recognized once per pipeline, a per-policy evaluation and the bill reuse them.
	capability.Annotate(pipeline, conf)
	l.WithField("provider", provider).Info("Running Rego/OPA rule engine")
	engine := opaengine.New()
	skip := func(filename string, content []byte) bool {
		return IsRegoFileBenchedForProvider(content, provider)
	}
	if err := engine.LoadFromFSFiltered(policyFS, skip); err != nil {
		l.WithError(err).Warn("Failed to load embedded Rego policies")
		return empty, []policyFailure{{Module: "policies", Err: err}}
	}
	controls := conf.PlumberConfig.ControlsFor(provider)
	ctx, cancel := context.WithTimeout(context.Background(), opaEvaluateTimeout)
	defer cancel()
	engineCfg := engineConfigFor(conf.PlumberConfig, controls, conf.GitlabURL)
	omitUnreadMergeGates(engineCfg, pipeline)
	engineCfg = addRunnerVerdicts(engineCfg, controls, pipeline, provider, conf.GitlabURL)
	findings, failed, err := engine.EvaluateModules(ctx, pipeline, engineCfg)
	if err != nil {
		// Nothing could run at all (nil pipeline, unbuildable input): the
		// failure carries no controls, applyPolicyFailures records it as a
		// whole-run reason, and every control reads not evaluated (#489).
		l.WithError(err).Error("Rego/OPA engine evaluation failed")
		return empty, []policyFailure{{Module: "engine", Err: err}}
	}
	skipControls := skipFilterWithMise(conf.SkipControlsFilter, conf.PlumberConfig)
	var failures []policyFailure
	for _, f := range failed {
		source, _ := engine.ModuleSource(f.Module)
		affected := activeControls(controlsDeclaredBy([]byte(source)), provider, controls, conf.ControlsFilter, skipControls)
		if len(affected) == 0 {
			// The failure touches no control this run evaluates (disabled,
			// filtered out, benched, or not this provider's): the same rule
			// that drops such a control's findings drops its failure, so a
			// policy the user opted out of cannot withhold the score.
			l.WithError(f.Err).WithField("policy", f.Module).Debug("Policy failed to evaluate but none of its controls is active this run")
			continue
		}
		l.WithError(f.Err).WithField("policy", f.Module).Error("Policy failed to evaluate; its controls are not evaluable this run")
		failures = append(failures, policyFailure{Module: f.Module, Err: f.Err, Controls: affected})
	}
	findings = FilterFindingsByEnabledControls(findings, provider, controls, conf.ControlsFilter, skipControls)
	// A nested finding closes on the nested fix, not on the direct
	// remediation of a reference the user cannot edit (spec section 6,
	// maintainer review of PR 549): rewritten once here, every output
	// reads it.
	NestedFixMessages(findings)
	if findings == nil {
		findings = empty
	}
	l.WithField("findingCount", len(findings)).Info("Rego/OPA engine evaluation completed")
	return findings, failures
}

// buildEngineConfig projects the relevant bits of the user's .plumber.yaml
// onto a Rego-friendly map. Policies read it as `input.config.<rule>.<key>`.
// Only the sections consumed by already-ported policies are included;
// additional entries land with each new policy. gitlabURL is
// conf.GitlabURL — only used to derive the scanned GitLab instance's host
// for componentAuthorizedSources; callers scoped to GitHub may pass "".
func buildEngineConfig(controls *configuration.ControlsConfig, gitlabURL string) map[string]any {
	if controls == nil {
		return nil
	}
	cfg := map[string]any{}

	if c := controls.ProjectMustHaveSecurityPolicySource; c != nil {
		// expectedProjectId / expectedProjectPath reach the engine only when set:
		// the Rego rule treats their absence as "require any linkage", the id as
		// the authoritative match, and the path as a case-insensitive fallback.
		entry := map[string]any{}
		if c.ExpectedProjectID != nil {
			entry["expectedProjectId"] = *c.ExpectedProjectID
		}
		if c.ExpectedProjectPath != nil {
			entry["expectedProjectPath"] = *c.ExpectedProjectPath
		}
		cfg["projectMustHaveSecurityPolicySource"] = entry
	}

	if c := controls.ContainerImageMustNotUseForbiddenTags; c != nil {
		if len(c.Tags) > 0 {
			cfg["imageMutableTag"] = map[string]any{
				"forbiddenTags": c.Tags,
			}
		}
		// Both image rules read the digest switch and the exemptions from
		// this one block.
		block := map[string]any{}
		if c.IsPinnedByDigestRequired() {
			block["mustBePinnedByDigest"] = true
		}
		if len(c.ExemptImages) > 0 {
			block["exemptImages"] = c.ExemptImages
		}
		if len(block) > 0 {
			cfg["containerImageMustNotUseForbiddenTags"] = block
		}
	}

	if c := controls.PipelineMustNotEnableDebugTrace; c != nil && len(c.ForbiddenVariables) > 0 {
		cfg["debugTrace"] = map[string]any{
			"forbiddenVariables": c.ForbiddenVariables,
		}
	}

	if c := controls.UntrustedTriggersMustNotWriteCache; c != nil {
		block := map[string]any{}
		if len(c.ExemptWorkflows) > 0 {
			block["exemptWorkflows"] = c.ExemptWorkflows
		}
		if len(c.ExemptJobs) > 0 {
			block["exemptJobs"] = c.ExemptJobs
		}
		if len(block) > 0 {
			cfg["untrustedTriggersMustNotWriteCache"] = block
		}
	}

	if c := controls.PipelineMustNotOverrideJobVariables; c != nil && len(c.Variables) > 0 {
		cfg["jobVariablesOverride"] = map[string]any{
			"protectedVariables": c.Variables,
		}
	}

	if c := controls.SecurityJobsMustNotBeWeakened; c != nil && len(c.SecurityJobPatterns) > 0 {
		cfg["securityJobsWeakened"] = map[string]any{
			"securityJobPatterns":     c.SecurityJobPatterns,
			"allowFailureMustBeFalse": c.AllowFailureMustBeFalse.IsEnabled(true),
			"whenMustNotBeManual":     c.WhenMustNotBeManual.IsEnabled(true),
			"rulesMustNotBeRedefined": c.RulesMustNotBeRedefined.IsEnabled(true),
		}
	}

	if c := controls.PipelineMustNotUseUnsafeVariableExpansion; c != nil && len(c.DangerousVariables) > 0 {
		cfg["unsafeVariableExpansion"] = map[string]any{
			"dangerousVariables": c.DangerousVariables,
			"allowedPatterns":    c.AllowedPatterns,
		}
	}

	if c := controls.BranchMustBeProtected; c != nil {
		entry := map[string]any{
			"namePatterns": c.NamePatterns,
		}
		if c.DefaultMustBeProtected != nil {
			entry["defaultMustBeProtected"] = *c.DefaultMustBeProtected
		}
		if c.AllowForcePush != nil {
			entry["allowForcePush"] = *c.AllowForcePush
		}
		if c.CodeOwnerApprovalRequired != nil {
			entry["codeOwnerApprovalRequired"] = *c.CodeOwnerApprovalRequired
		}
		if c.MinPushAccessLevel != nil {
			entry["minPushAccessLevel"] = *c.MinPushAccessLevel
		}
		if c.MinMergeAccessLevel != nil {
			entry["minMergeAccessLevel"] = *c.MinMergeAccessLevel
		}
		cfg["branchMustBeProtected"] = entry
	}

	if c := controls.TagMustBeProtected; c != nil {
		cfg["tagMustBeProtected"] = map[string]any{
			"namePatterns":              c.EffectiveNamePatterns(),
			"requireCreationRestricted": c.IsCreationRestrictionRequired(),
		}
	}

	if c := controls.MergeRequestApprovalRulesMustRequireMinimumApprovals; c != nil {
		entry := map[string]any{}
		if c.MinimumRequiredApprovals != nil {
			entry["minimumRequiredApprovals"] = *c.MinimumRequiredApprovals
		}
		cfg["mergeRequestApprovalRulesMustRequireMinimumApprovals"] = entry
	}

	if c := controls.NumberOfProjectMembersMustRespectQuota; c != nil {
		entry := map[string]any{}
		setInt := func(key string, v *int) {
			if v != nil {
				entry[key] = *v
			}
		}
		setInt("ownerMin", c.OwnerMin)
		setInt("ownerMax", c.OwnerMax)
		setInt("maintainerMin", c.MaintainerMin)
		setInt("maintainerMax", c.MaintainerMax)
		setInt("developerMin", c.DeveloperMin)
		setInt("developerMax", c.DeveloperMax)
		setInt("totalMin", c.TotalMin)
		setInt("totalMax", c.TotalMax)
		cfg["numberOfProjectMembersMustRespectQuota"] = entry
	}

	if c := controls.MergeRequestApprovalSettingsMustBeCompliant; c != nil {
		// Only SET expectations reach the engine: the Rego rule treats an
		// absent key as "not checked", which is what makes every expectation
		// optional.
		entry := map[string]any{}
		if c.PreventApprovalByAuthor != nil {
			entry["preventApprovalByAuthor"] = *c.PreventApprovalByAuthor
		}
		if c.PreventApprovalsByCommitters != nil {
			entry["preventApprovalsByCommitters"] = *c.PreventApprovalsByCommitters
		}
		if c.PreventEditingApprovalRulesInMR != nil {
			entry["preventEditingApprovalRulesInMR"] = *c.PreventEditingApprovalRulesInMR
		}
		if c.RequireReAuthToApprove != nil {
			entry["requireReAuthToApprove"] = *c.RequireReAuthToApprove
		}
		if c.BehaviorWhenCommitIsAdded != nil {
			entry["behaviorWhenCommitIsAdded"] = *c.BehaviorWhenCommitIsAdded
		}
		cfg["mergeRequestApprovalSettingsMustBeCompliant"] = entry
	}

	if c := controls.MergeRequestSettingsMustBeCompliant; c != nil {
		// Only SET expectations reach the engine: the Rego rule treats an
		// absent key as "not checked", which is what makes every expectation
		// optional (unlike the legacy platform's unconditional equality).
		entry := map[string]any{}
		if c.MergeMethod != nil {
			entry["mergeMethod"] = *c.MergeMethod
		}
		if c.SquashOption != nil {
			entry["squashOption"] = *c.SquashOption
		}
		if c.MergePipelinesEnabled != nil {
			entry["mergePipelinesEnabled"] = *c.MergePipelinesEnabled
		}
		if c.MergeTrainsEnabled != nil {
			entry["mergeTrainsEnabled"] = *c.MergeTrainsEnabled
		}
		if c.AllowMergeOnSkippedPipeline != nil {
			entry["allowMergeOnSkippedPipeline"] = *c.AllowMergeOnSkippedPipeline
		}
		if c.ResolveOutdatedDiffDiscussions != nil {
			entry["resolveOutdatedDiffDiscussions"] = *c.ResolveOutdatedDiffDiscussions
		}
		if c.PrintingMergeRequestLinkEnabled != nil {
			entry["printingMergeRequestLinkEnabled"] = *c.PrintingMergeRequestLinkEnabled
		}
		if c.RemoveSourceBranchAfterMerge != nil {
			entry["removeSourceBranchAfterMerge"] = *c.RemoveSourceBranchAfterMerge
		}
		if c.PipelinesMustSucceed != nil {
			entry["pipelinesMustSucceed"] = *c.PipelinesMustSucceed
		}
		if c.AllThreadsMustBeResolved != nil {
			entry["allThreadsMustBeResolved"] = *c.AllThreadsMustBeResolved
		}
		cfg["mergeRequestSettingsMustBeCompliant"] = entry
	}

	if c := controls.IncludesMustNotUseForbiddenVersions; c != nil {
		// The EFFECTIVE value, not the raw pointer: unset means true
		// (ruling R6 of the 2026-09-22 issues-page review), and the rule
		// reads an absent key the same way.
		cfg["includesForbiddenVersions"] = map[string]any{
			"forbiddenVersions":               c.ForbiddenVersions,
			"defaultBranchIsForbiddenVersion": c.IsDefaultBranchForbidden(),
		}
	}

	if c := controls.ContainerImageMustComeFromAuthorizedSources; c != nil {
		trustOfficial := false
		if c.TrustDockerHubOfficialImages != nil {
			trustOfficial = *c.TrustDockerHubOfficialImages
		}
		cfg["imageAuthorizedSources"] = map[string]any{
			"trustedUrls":            c.TrustedUrls,
			"trustDockerHubOfficial": trustOfficial,
		}
	}

	if c := controls.PipelineMustNotExecuteUnverifiedScripts; c != nil && len(c.TrustedUrls) > 0 {
		cfg["unverifiedScripts"] = map[string]any{
			"trustedUrls": c.TrustedUrls,
		}
	}

	if c := controls.PipelineMustIncludeComponent; c != nil && c.IsEnabled() {
		if groups, err := c.GetResolvedRequiredGroups(); err == nil && len(groups) > 0 {
			cfg["pipelineMustIncludeComponent"] = map[string]any{
				"requiredGroups": toAnyGroups(groups),
			}
		}
	}

	if c := controls.PipelineMustIncludeTemplate; c != nil && c.IsEnabled() {
		if groups, err := c.GetResolvedRequiredGroups(); err == nil && len(groups) > 0 {
			cfg["pipelineMustIncludeTemplate"] = map[string]any{
				"requiredGroups": toAnyGroups(groups),
			}
		}
	}

	// componentAuthorizedSources: no environment-variable resolution.
	// Trust is either an explicit trustedComponents allowlist pattern, or
	// derived dynamically from the scanned project's own namespace/instance
	// via trustSameGroupComponents / trustSameInstanceComponents — modeled
	// on githubActionMustComeFromAuthorizedSources's trustSameOrgActions,
	// which reads input.pipeline.projectPath instead of trusting Plumber's
	// own process environment.
	if c := controls.ComponentMustComeFromAuthorizedSources; c != nil && c.IsEnabled() {
		trustSameGroup := true
		if c.TrustSameGroupComponents != nil {
			trustSameGroup = *c.TrustSameGroupComponents
		}

		trustSameInstance := true
		if c.TrustSameInstanceComponents != nil {
			trustSameInstance = *c.TrustSameInstanceComponents
		}

		if isGitlabSaaS(gitlabURL) {
			trustSameInstance = false
		}

		// trustGitlabOfficialComponents defaults to true: GitLab's own
		// curated catalog (gitlab.com/components/*, gitlab.com/gitlab-org/*)
		// is the most common legitimate component source on gitlab.com,
		// like trustGithubOfficialActions for actions/* and github/*.
		trustOfficial := true
		if c.TrustGitlabOfficialComponents != nil {
			trustOfficial = *c.TrustGitlabOfficialComponents
		}

		entry := map[string]any{
			"trustSameGroupComponents":      trustSameGroup,
			"trustSameInstanceComponents":   trustSameInstance,
			"trustGitlabOfficialComponents": trustOfficial,
			"instanceHost":                  gitlabInstanceHost(gitlabURL),
		}
		if len(c.TrustedComponents) > 0 {
			entry["trustedComponents"] = c.TrustedComponents
		}
		cfg["componentAuthorizedSources"] = entry
	}

	// functionAuthorizedSources: same dynamic same-namespace model as
	// componentAuthorizedSources — same-group trust is host-bound. A ref
	// may name the instance's web host (deprecated git form, projected
	// here) or its container registry host (OCI form, the supported one),
	// which travels on the pipeline as input.pipeline.registryHost (see
	// applyGitLabRegistryHost).
	if c := controls.FunctionMustComeFromAuthorizedSources; c != nil && c.IsEnabled() {
		trustSameGroup := true
		if c.TrustSameGroupFunctions != nil {
			trustSameGroup = *c.TrustSameGroupFunctions
		}
		entry := map[string]any{
			"trustSameGroupFunctions": trustSameGroup,
			"instanceHost":            gitlabInstanceHost(gitlabURL),
		}
		if len(c.TrustedFunctions) > 0 {
			entry["trustedFunctions"] = c.TrustedFunctions
		}
		cfg["functionAuthorizedSources"] = entry
	}

	if c := controls.ActionsMustBePinnedByCommitSha; c != nil && c.IsEnabled() {
		entry := map[string]any{}
		if len(c.TrustedOwners) > 0 {
			entry["trustedOwners"] = c.TrustedOwners
		}
		cfg["actionsMustBePinnedByCommitSha"] = entry
	}

	if c := controls.GithubActionMustComeFromAuthorizedSources; c != nil && c.IsEnabled() {
		// trustGithubOfficialActions defaults to true: the first-party
		// actions/* and github/* owners are inside any workflow's
		// implicit trust boundary, so trust them unless explicitly
		// opted out.
		trustOfficial := true
		if c.TrustGithubOfficialActions != nil {
			trustOfficial = *c.TrustGithubOfficialActions
		}
		// trustSameOrgActions also defaults to true: an org's own actions
		// (same owner as the scanned repo) are inside its trust boundary.
		trustSameOrg := true
		if c.TrustSameOrgActions != nil {
			trustSameOrg = *c.TrustSameOrgActions
		}
		entry := map[string]any{
			"trustGithubOfficialActions": trustOfficial,
			"trustSameOrgActions":        trustSameOrg,
			"minimumStars":               c.MinimumStars,
		}
		if len(c.TrustedGithubActions) > 0 {
			entry["trustedGithubActions"] = c.TrustedGithubActions
		}
		cfg["githubActionMustComeFromAuthorizedSources"] = entry
	}

	if c := controls.WorkflowMustIncludeRequiredActions; c != nil && c.IsEnabled() {
		if groups, err := c.GetResolvedRequiredGroups(); err == nil && len(groups) > 0 {
			cfg["workflowMustIncludeRequiredActions"] = map[string]any{
				"requiredGroups": toAnyGroups(groups),
			}
		}
	}

	if len(cfg) == 0 {
		return nil
	}
	return cfg
}

// toAnyGroups converts a [][]string (DNF requiredGroups) into a nested
// []any slice so OPA sees it as a plain JSON array of arrays.
func toAnyGroups(groups [][]string) []any {
	out := make([]any, len(groups))
	for i, g := range groups {
		inner := make([]any, len(g))
		for j, p := range g {
			inner[j] = p
		}
		out[i] = inner
	}
	return out
}

// gitlabInstanceHost strips the scheme (and any trailing slash) from a
// GitLab base URL and lowercases it, e.g. "https://GitLab.com/" ->
// "gitlab.com". Hostnames are case-insensitive.
func gitlabInstanceHost(gitlabURL string) string {
	host := gitlabURL
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	return strings.ToLower(strings.TrimSuffix(host, "/"))
}

// isGitlabSaaS reports whether gitlabURL points at gitlab.com, the
// multi-tenant SaaS instance — as opposed to a self-hosted instance,
// which is already inside the scanning org's trust boundary.
func isGitlabSaaS(gitlabURL string) bool {
	return gitlabInstanceHost(gitlabURL) == "gitlab.com"
}

// RunAnalysis executes the complete pipeline analysis for a GitLab project
func RunAnalysis(conf *configuration.Configuration) (*AnalysisResult, error) {
	l := l.WithFields(logrus.Fields{
		"action":      "RunAnalysis",
		"projectPath": conf.ProjectPath,
		"gitlabURL":   conf.GitlabURL,
	})
	l.Info("Starting pipeline analysis")

	result := &AnalysisResult{
		ProjectPath: conf.ProjectPath,
	}

	///////////////////////
	// Fetch Project Info from GitLab
	///////////////////////
	reportProgress(conf, 1, "Fetching project information")
	var project *gitlab.Project
	identityFromEnvironment := false
	// In platform mode the project's identity comes from the environment
	// GitLab already put it in. That is not only two requests cheaper: this
	// lookup is the FIRST call a run makes, a 401 here is not a network
	// error, and so a token that cannot read the project aborts the whole
	// analysis before a single control is evaluated. Sourcing it from the
	// job removes the one call that turns a missing token into no report at
	// all.
	if conf.PlatformRun.Engaged() {
		if fromEnv, ok := gitlab.ProjectFromCIEnvironment(conf.ProjectPath, conf.PlatformRun.SnapshotCIConfigPath()); ok {
			project = fromEnv
			identityFromEnvironment = true
			l.Info("Project information taken from the CI environment (no API call)")
		}
	}
	if project == nil {
		l.Info("Fetching project information from GitLab")
		fetched, err := gitlab.FetchProjectDetails(conf.ProjectPath, conf.GitlabToken, conf.GitlabURL, conf)
		if err != nil {
			// A network/timeout failure here is incomplete data, not a bad
			// project: degrade (exit 3, honest) instead of hard-failing (exit 2).
			// A definitive answer (404 not-found, auth) still hard-fails (#220).
			if isNetworkError(err) {
				l.WithError(err).Warn("Project information fetch failed (network); reporting incomplete data")
				markDegraded(result, "project information could not be fetched (network or timeout)")
				result.CiValid = false
				markPackageManagersGap(result, conf.PlumberConfig)
				return result, nil
			}
			l.WithError(err).Error("Failed to fetch project from GitLab")
			result.CiValid = false
			result.CiMissing = true
			return result, err
		}
		project = fetched
	}

	// Update result with project info
	result.ProjectID = project.IDOnPlatform
	result.DefaultBranch = project.DefaultBranch
	result.HeadCommitSha = project.LatestHeadCommitSha

	l.WithFields(logrus.Fields{
		"projectID":     project.IDOnPlatform,
		"projectName":   project.Name,
		"defaultBranch": project.DefaultBranch,
		"ciConfigPath":  project.CiConfPath,
		"archived":      project.Archived,
	}).Info("Project information fetched")

	// Apply --ci-config-path override before converting to ProjectInfo so that
	// all downstream code (local file resolution, remote fetch) uses the custom path.
	if conf.CIConfigPathOverride != "" {
		project.CiConfPath = conf.CIConfigPathOverride
		clearProgressLine(conf)
		fmt.Fprintf(os.Stderr, "Using custom CI config path: %s\n", conf.CIConfigPathOverride)
		l.WithField("ciConfigPathOverride", conf.CIConfigPathOverride).Info("CI config path overridden by --ci-config-path flag")
	}

	// Convert to ProjectInfo for collectors
	projectInfo := project.ToProjectInfo()

	// ToProjectInfo defaults AnalyzeBranch to the project's DEFAULT branch,
	// which is right for a run that named no branch and had to ask the API
	// what it was looking at. A CI job knows: it analyses the ref it checked
	// out. Leaving the default in place would read the branch's own CI file
	// off disk and then label every source link with the default branch.
	if identityFromEnvironment && conf.Branch == "" {
		if ref := gitlab.CIAnalyzedRef(); ref != "" {
			projectInfo.AnalyzeBranch = ref
		}
	}

	// The --branch flag specifies which branch's CI config to analyze,
	// NOT the project's default branch. Keep them separate.
	// projectInfo.DefaultBranch = actual default branch from GitLab API (e.g., "main")
	// projectInfo.AnalyzeBranch = branch to analyze from CLI (e.g., "testing-branch" or defaults to DefaultBranch)
	if conf.Branch != "" {
		projectInfo.AnalyzeBranch = conf.Branch

		// When analyzing a non-default branch, fetch the correct SHA so that
		// GitLab's ciConfig GraphQL query resolves include:local files from
		// the target branch's file tree, not the default branch's.
		//
		// This correction exists because the API hands back the DEFAULT
		// branch's head. An identity taken from the environment already
		// carries $CI_COMMIT_SHA, so there is usually nothing to correct.
		//
		// "Usually" is the whole point: $CI_COMMIT_SHA is the head of the ref
		// this JOB is building, which is the analyzed ref only when the two
		// are the same. Analysing release/2.0 from a job building main would
		// otherwise read release/2.0's CI file while resolving its
		// include:local entries against main's tree - a configuration that
		// parses cleanly either way and is silently the wrong one. When they
		// differ the run genuinely needs a sha it does not have, and the
		// extra request is the correct price.
		envShaIsAnalyzedRef := identityFromEnvironment && gitlab.CheckoutIsAtRef(conf.Branch)
		if conf.Branch != projectInfo.DefaultBranch && !envShaIsAnalyzedRef {
			branchSha, err := gitlab.FetchLatestCommitSha(
				conf.GitlabToken, conf.GitlabURL, conf.ProjectPath, conf.Branch, conf,
			)
			if err != nil {
				l.WithError(err).Warn("Unable to fetch commit SHA for analyze branch, using default branch SHA")
			} else {
				projectInfo.LatestHeadCommitSha = branchSha
			}
		}
	}
	result.AnalyzeBranch = projectInfo.AnalyzeBranch
	if projectInfo.LatestHeadCommitSha != "" {
		result.HeadCommitSha = projectInfo.LatestHeadCommitSha
	}

	///////////////////////
	// Resolve CI config source (local file vs remote)
	///////////////////////

	// Priority:
	// 1. If --branch is defined: use remote file on that branch
	// 2. If in a git repo, the local repo IS the analyzed project, and the CI config
	//    file exists locally: use local file (+ resolve include:local from filesystem)
	// 3. Otherwise: use remote file (current default behavior)
	//
	// Platform mode adds a fourth case that overrides rule 1. A CI job names
	// its own branch on every run, so rule 1 would send every run to the API
	// for a file the job already has on disk - and that read is the last
	// thing standing between a tokenless run and a complete one. It is only
	// taken when the checkout genuinely holds the analyzed ref
	// (CheckoutIsAtRef): a working tree at a different branch parses just as
	// cleanly and would be silently wrong.
	if gitlabCheckoutIsAnalyzed(conf) {
		localCIPath, cErr := gitlab.ResolveWithinRepo(conf.GitRepoRoot, project.CiConfPath)
		if cErr != nil {
			l.WithFields(logrus.Fields{
				"ciConfPath": project.CiConfPath,
				"error":      cErr,
			}).Warn("Local CI config path escapes the repository; using remote")
		} else if content, err := utils.ReadFileLimit(localCIPath, maxLocalCIConfigBytes); err == nil {
			conf.LocalCIConfigContent = content
			conf.UsingLocalCIConfig = true
			// The run header reports "CI config: local file"; the path and the
			// --branch hint stay in the verbose log to keep normal output clean.
			l.WithField("localCIPath", localCIPath).Info("Using local CI configuration file (pass --branch to fetch the CI config from GitLab instead)")
		} else if os.IsNotExist(err) {
			l.WithField("localCIPath", localCIPath).Debug("Local CI config file not found, will use remote")
		} else {
			// The file is present but could not be read (e.g. it exceeds the
			// size limit). Surface it instead of silently scoring against the
			// remote CI as though no local file existed.
			clearProgressLine(conf)
			fmt.Fprintf(os.Stderr, "Local CI configuration at %s could not be read (%v); using remote CI configuration instead\n", localCIPath, err)
			l.WithFields(logrus.Fields{
				"localCIPath": localCIPath,
				"error":       err,
			}).Warn("Local CI config file present but unreadable; using remote")
		}
	} else if conf.Branch != "" {
		clearProgressLine(conf)
		fmt.Fprintf(os.Stderr, "Using remote CI configuration from branch: %s\n", projectInfo.AnalyzeBranch)
	}

	result.CIConfigSource = "remote"
	if conf.UsingLocalCIConfig {
		result.CIConfigSource = "local"
	}

	///////////////////////
	// Run Data Collections
	///////////////////////

	// 1. Run Pipeline Origin data collection
	reportProgress(conf, 2, "Collecting pipeline origins")
	l.Info("Running Pipeline Origin data collection")
	originDC := &gitlab.GitlabPipelineOriginDataCollection{}
	pipelineOriginData, pipelineOriginMetrics, err := originDC.Run(projectInfo, conf.GitlabToken, conf)
	if err != nil {
		// Network/timeout → degrade (exit 3); a definitive error still hard-
		// fails (exit 2). Same gate as project resolution above (#220).
		if isNetworkError(err) {
			l.WithError(err).Warn("Pipeline Origin data collection failed (network); reporting incomplete data")
			markDegraded(result, "pipeline configuration could not be fetched (network or timeout)")
			result.CiValid = false
			markPackageManagersGap(result, conf.PlumberConfig)
			return result, nil
		}
		l.WithError(err).Error("Pipeline Origin data collection failed")
		result.CiValid = false
		result.CiMissing = true
		return result, err
	}

	result.CiValid = pipelineOriginData.CiValid
	result.CiMissing = pipelineOriginData.CiMissing

	// Record the CI configuration this run evaluated (#443): the resolved
	// merged pipeline every finding came from, under its ci_config_path.
	// JSON-report only (the field is read only by the report builder).
	if pipelineOriginData.MergedResponse != nil {
		result.AnalyzedCIConfig = gitlabAnalyzedCIConfig(project.CiConfPath, pipelineOriginData.MergedResponse.CiConfig.MergedYaml)
	}

	// An include that failed to resolve drops its jobs from the merged
	// pipeline, so the analysis ran on a partial config. Flag degraded (the
	// run still evaluates what it has, like a GitHub partial) so the score is
	// withheld rather than scored against an incomplete pipeline (#220).
	//
	// That reasoning holds only when THIS run built the merged pipeline. In
	// platform mode it did not: the pipeline comes from the platform and
	// already contains every job, and the per-include merge is run purely to
	// learn which include contributed which job. A failed include there
	// costs attribution, not jobs - so degrading the run would withhold the
	// score over a loss that did not happen, and, because degraded maps to
	// exit 3, would fail the CI job that was working correctly.
	//
	// The attribution loss is not swallowed: markPlatformLaneGaps reports
	// every control that depended on it as not_evaluable and drops their
	// findings, which is the proportionate signal for what actually went
	// missing.
	_, mergedFromPlatform := conf.PlatformRun.MergedYAML()
	if n := len(pipelineOriginData.IncludesFailed); n > 0 && !mergedFromPlatform {
		markDegraded(result, fmt.Sprintf("%d include(s) could not be resolved; their jobs were not analysed", n))
	}

	// Capture CI config errors for output
	if len(pipelineOriginData.CiErrors) > 0 {
		result.CiErrors = pipelineOriginData.CiErrors
		// A fetch-level error (GraphQL timeout, rate-limit, lost network)
		// leaves us with no pipeline data, so every control would score a
		// vacuous 100%. Flag the run degraded so the renderer withholds the
		// letter score and marks the controls "not evaluated" (#220). A
		// syntactically invalid but successfully fetched config (the
		// MergedResponse branch below) is a real user-fixable finding, not a
		// degraded collection, so it does not set the flag.
		result.DataCollectionDegraded = true
		result.DegradedReasons = append(result.DegradedReasons, pipelineOriginData.CiErrors...)
	} else if pipelineOriginData.MergedResponse != nil && len(pipelineOriginData.MergedResponse.CiConfig.Errors) > 0 {
		result.CiErrors = pipelineOriginData.MergedResponse.CiConfig.Errors
	}

	// Store origin metrics
	if pipelineOriginMetrics != nil {
		result.PipelineOriginMetrics = &PipelineOriginMetricsSummary{
			JobTotal:            pipelineOriginMetrics.JobTotal,
			JobHardcoded:        pipelineOriginMetrics.JobHardcoded,
			OriginTotal:         pipelineOriginMetrics.OriginTotal,
			OriginComponent:     pipelineOriginMetrics.OriginComponent,
			OriginLocal:         pipelineOriginMetrics.OriginLocal,
			OriginProject:       pipelineOriginMetrics.OriginProject,
			OriginRemote:        pipelineOriginMetrics.OriginRemote,
			OriginTemplate:      pipelineOriginMetrics.OriginTemplate,
			OriginGitLabCatalog: pipelineOriginMetrics.OriginGitLabCatalog,
			OriginOutdated:      pipelineOriginMetrics.OriginOutdated,
		}
	}

	// Project members (ISSUE-507): read from the platform snapshot's members
	// lane when it is served, from GitLab with the run's own token otherwise.
	// Never with a job token in platform mode: members/all refuses it, and
	// the lane exists so the run does not have to ask.
	//
	// Collected HERE, before the early returns below, because the control
	// reads the member listing and never the CI file: a project with no valid
	// .gitlab-ci.yml (a limited analysis) must still get its verdict.
	var membersData *gitlab.GitlabMembersAnalysisData
	if anyCollectionConfig(conf, projectMemberQuotaControlEnabled) {
		result.markLaneCollected(laneGitLabMembers)
		if fromSnapshot, served := gitlab.MembersFromSnapshot(conf.PlatformRun); served {
			membersData = fromSnapshot
		} else if !conf.PlatformRun.Engaged() && anyCollectionConfig(conf, projectMemberQuotaHasBound) {
			var mErr error
			membersData, mErr = gitlab.CollectProjectMembers(projectInfo, conf.GitlabToken, conf)
			// Every unknown outcome (a hard error, a 403/404 folded into
			// Known=false with no error, or the page cap) leaves the counts
			// unreadable: say why rather than a bare error status. Only a
			// network failure additionally degrades a complete run.
			if mErr != nil || (membersData != nil && !membersData.Known) {
				result.MarkNotEvaluable(controlProjectMemberQuota, ReasonCollectionFailed)
			}
			if mErr != nil && isNetworkError(mErr) {
				markDegraded(result, degradedReasonMembersPrefix+" (network or timeout)")
			}
		}
	}

	// If limited analysis (CI invalid or missing), return early
	// Note: when using local CI config, errors are returned directly by the
	// collector (hard fail) and won't reach this point. The mise files were
	// not read either: mise-en-place reports not evaluated, never passed.
	if pipelineOriginData.LimitedAnalysis {
		l.Info("Limited analysis due to CI configuration errors")
		attachMemberQuotaOnly(l, conf, project, membersData, result)
		markPackageManagersGap(result, conf.PlumberConfig)
		return result, nil
	}

	// 2. Run Pipeline Image data collection
	reportProgress(conf, 3, "Collecting pipeline images")
	l.Info("Running Pipeline Image data collection")
	imageDC := &gitlab.GitlabPipelineImageDataCollection{}
	pipelineImageData, pipelineImageMetrics, err := imageDC.Run(projectInfo, conf.GitlabToken, conf, pipelineOriginData)
	if err != nil {
		// Network/timeout during image/variable collection → degrade (exit 3)
		// instead of the raw exit-2 hard fail this used to produce, matching
		// the origin path. A definitive error still hard-fails (#220).
		if isNetworkError(err) {
			l.WithError(err).Warn("Pipeline Image data collection failed (network); reporting incomplete data")
			markDegraded(result, "pipeline image/variable data could not be fetched (network or timeout)")
			result.CiValid = false
			attachMemberQuotaOnly(l, conf, project, membersData, result)
			markPackageManagersGap(result, conf.PlumberConfig)
			return result, nil
		}
		l.WithError(err).Error("Pipeline Image data collection failed")
		return result, err
	}

	// Store image metrics
	if pipelineImageMetrics != nil {
		result.PipelineImageMetrics = &PipelineImageMetricsSummary{
			Total: pipelineImageMetrics.Total,
		}
	}

	// Store raw collected data for PBOM generation
	result.PipelineImageData = pipelineImageData
	result.PipelineOriginData = pipelineOriginData

	// Branch protection and MR approvals: from the platform's snapshot when
	// it has taken the lane over, from GitLab otherwise.
	//
	// This is issue #368's lane split at its clearest. Listing protected
	// branches and reading approval rules both need rights a CI job token
	// does not have, and both are the SAME data for every run of the same
	// project, so a project scanned once per .plumber.yaml would pay for
	// them once per config file. The platform collects them on its own
	// schedule and the runner reads the result.
	//
	// In platform mode the decision to fetch is the union of the resolved
	// policies' configurations, not this run's own file (row 62).
	var protectionData *gitlab.GitlabProtectionAnalysisData
	if anyCollectionConfig(conf, protectionDataNeeded) {
		result.markLaneCollected(laneGitLabProtection)
		reportProgress(conf, 9, "Checking branch protection")
		if fromSnapshot, served := gitlab.ProtectionFromSnapshot(conf.PlatformRun); served {
			protectionData = fromSnapshot
		} else {
			protectionDC := &gitlab.GitlabProtectionDataCollection{}
			pData, _, pErr := protectionDC.Run(projectInfo, conf.GitlabToken, conf)
			if pErr != nil {
				// A network failure here leaves branchMustBeProtected with zero
				// branches → a vacuous 100% green. Flag degraded so that control's
				// pass is not trusted (mirrors the GitHub branch path, #220). A
				// non-network failure stays a soft warn as before. The approval-rule
				// controls need no degraded flag here: a nil protectionData makes
				// them report not-evaluable via StatusFor.
				if isNetworkError(pErr) {
					markDegraded(result, degradedReasonBranchProtectionPrefix+" (network or timeout)")
				}
				l.WithError(pErr).Warn("Protection data collection failed; branch and approval-rule policies will see no data")
			} else {
				protectionData = pData
			}
		}
	}

	// Settings CI/CD variables: same split. The Rego policies need the
	// protected/masked flags, never the values, which is exactly what the
	// platform serves — and is why this lane can move without the snapshot
	// ever holding a secret.
	var variablesData *gitlab.GitlabVariablesAnalysisData
	if anyCollectionConfig(conf, cicdVariableControlEnabled) {
		result.markLaneCollected(laneGitLabVariables)
		reportProgress(conf, 10, "Checking CI/CD variables")
		if fromSnapshot, served := gitlab.VariablesFromSnapshot(conf.PlatformRun); served {
			variablesData = fromSnapshot
		} else {
			var vErr error
			variablesData, vErr = gitlab.CollectGitlabVariables(conf.ProjectPath, conf.GitlabToken, conf)
			if vErr != nil && isNetworkError(vErr) {
				// A transient network failure fetching variables degrades the run
				// (exit 3), matching the branch/image collectors (#220). A
				// permission failure (401/403 or a null project) is NOT network, so
				// it stays a plain not-evaluable — variablesData.Known is false and
				// StatusFor reports it without failing an otherwise-complete run.
				markDegraded(result, degradedReasonVariablesPrefix+" (network or timeout)")
			}
		}
	}

	// The security-policy linkage is read on its own, NOT inside the protection
	// collection. It is a GraphQL surface, unrelated to the REST protection
	// endpoints, and nesting it there made ISSUE-601 hostage to them: a token
	// that cannot list branches aborts that collection before the read is ever
	// reached, leaving the control not-evaluable on a linkage it could have read.
	//
	// In platform mode it comes from the snapshot's security_policy_project
	// lane, which the platform has served since 2026-08-27. GraphQL is
	// never queried there, in either direction: a served lane makes the
	// request unnecessary, and an absent or degraded one makes it
	// pointless, because a CI job token cannot read that field at all. The
	// control then reports not_evaluable over a nil collection rather than
	// spending a privileged credential on an answer the run cannot use.
	var securityPolicyData *gitlab.SecurityPolicyData
	if anyCollectionConfig(conf, securityPolicyControlEnabled) {
		result.markLaneCollected(laneGitLabSecurityPolicy)
		if fromSnapshot, served := gitlab.SecurityPolicyFromSnapshot(conf.PlatformRun); served {
			securityPolicyData = fromSnapshot
		} else if !conf.PlatformRun.Engaged() {
			var spErr error
			securityPolicyData, spErr = gitlab.CollectSecurityPolicy(conf.ProjectPath, conf.GitlabToken, conf.GitlabURL, conf)
			if spErr != nil && isNetworkError(spErr) {
				// A transient network failure must not read as a clean pass: degrade
				// the run (exit 3) the way the variables and branch collectors do. A
				// permission failure is NOT network, so it stays a plain
				// not-evaluable via Known=false without failing a complete run.
				markDegraded(result, degradedReasonSecurityPolicyPrefix+" (network or timeout)")
			}
		}
	}

	// Tag protection (ISSUE-510) is read on its own, outside the protection
	// collection, for the same reason as the security-policy linkage: a
	// failure there must not cost the branch and approval controls their
	// data, nor theirs this one. Platform mode reads the snapshot's
	// tag_protection lane and never fetches it (a CI job token holds no
	// rights to it either): a platform that predates the lane makes the
	// control report lane_not_served, a failed collection
	// snapshot_lane_degraded (snapshotLaneControls).
	tagData := collectGitLabTagProtection(l, conf, result)

	// Project members: read from the platform snapshot's members lane when it
	// is served, from GitLab with the run's own token otherwise. Never with a
	// job token in platform mode: members/all refuses it, and the lane exists
	// so the run does not have to ask.
	// Project members: collected earlier in the run (membersData, above the
	// limited-analysis returns), because the control reads no CI file.

	// Rego/OPA rule engine evaluation — the single authoritative
	// compliance path (the legacy Go controls were retired in
	// docs/REFACTOR_MULTI_PROVIDER.md §8 Phase A).
	findings, err := runRegoEngine(l, conf, project, pipelineOriginData, pipelineImageData, protectionData, variablesData, securityPolicyData, tagData, membersData, result)
	if err != nil {
		return nil, err
	}
	result.Findings = findings
	result.ProtectionData = protectionData
	// An approval-rule control that ran but saw zero rules is the ambiguous
	// GitLab-Free-vs-premium-with-no-rules case (the approvals API 200-empties
	// on Free). Flag it so the renderers can surface a Premium/Ultimate caveat.
	result.ApprovalRulesTierCaveat = approvalRulesTierCaveatApplies(conf, protectionData)
	result.VariablesData = variablesData
	// The approval-settings API gives no tier signal at all (Free 200-defaults
	// every protection off), so "no protection in effect" is the only heuristic;
	// surface the same Premium/Ultimate caveat next to ISSUE-503.
	result.MRApprovalSettingsTierCaveat = mrApprovalSettingsTierCaveatApplies(conf, protectionData)
	// ISSUE-506 can require Premium/Ultimate MR settings (merge trains, merged-
	// results pipelines) the project cannot turn on without a paid tier; flag
	// those so the renderers advise disabling the specific expectation rather
	// than presenting an unfixable failure.
	result.MRSettingsPremiumCaveatFields = mrSettingsPremiumFieldsNeedingUpgrade(conf, protectionData)
	// ISSUE-601 is not-evaluable when the linkage could not be read (auth error /
	// field unavailable): the collector leaves SecurityPolicyKnown false, so
	// StatusFor reports error rather than a false pass. When it WAS read but
	// nothing is linked, surface the conditional Ultimate tier caveat.
	result.SecurityPolicyData = securityPolicyData
	result.SecurityPolicyEvaluable = securityPolicyData != nil && securityPolicyData.Known
	result.SecurityPolicyTierCaveat = securityPolicyTierCaveatApplies(conf, securityPolicyData)
	// ISSUE-507 is not-evaluable when the member counts are unknown (never
	// collected, 403/404, page cap, degraded lane): StatusFor reads MembersData.
	result.MembersData = membersData

	// Platform mode reads the merged configuration from the platform rather
	// than resolving it through an API the runner has no rights to. Record
	// which controls that lane could not feed, so their empty findings
	// lists report not_evaluable instead of passing.
	// A collection this run makes itself and could not complete, in either
	// mode. Runs before the platform lane marking so the more specific
	// reason wins where both apply (MarkNotEvaluable is first-reason-wins).
	result.MarkFailedCollections(GitLabControls(conf.PlumberConfig))

	// Likewise unconditional: these are checks this run makes itself, and a
	// standalone run that could not complete one was reporting a pass on it.
	MarkOwnCollectionGaps(result, GitLabControls(conf.PlumberConfig))
	markTagProtectionGap(result, GitLabControls(conf.PlumberConfig))
	// Runs after the findings above exist: the mark depends on whether the
	// control reports a deviation.
	markMergeGatesGap(result, conf)
	markPackageManagersGap(result, conf.PlumberConfig)

	markPlatformLaneGaps(result, conf)

	// An enabled control asserting nothing until its substantive fields are set is not a clean
	// pass either (#459): it is not_evaluable, config_required, same as any other lane gap.
	MarkUnconfiguredControls(result, GitLabControls(conf.PlumberConfig), conf.PlumberConfig, configuration.ProviderGitLab)

	reportProgress(conf, analysisStepCount, "Analysis complete")

	l.WithFields(logrus.Fields{
		"ciValid":   result.CiValid,
		"ciMissing": result.CiMissing,
	}).Info("Pipeline analysis completed")

	return result, nil
}
