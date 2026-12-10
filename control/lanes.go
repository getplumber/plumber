package control

import (
	"slices"
	"strings"

	"github.com/getplumber/plumber/configuration"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/internal/platform"
)

// Machine-readable reasons a control's data lane supplied nothing. They
// travel to the platform on the finding, so an operator can tell "we could
// not check this" apart from "this passed" without reading prose.
const (
	// ReasonResolutionUnavailable: no merged CI configuration could be
	// obtained for this run, so nothing that reads the merged pipeline can
	// be evaluated.
	ReasonResolutionUnavailable = "resolution_unavailable"

	// ReasonIncludeAttributionUnavailable: a merged configuration IS
	// available, but not the per-include attribution (which include came
	// from which project, at which ref and blob) that only the git host's
	// config-merge API returns. Controls that reason about includes
	// themselves cannot run on merged YAML alone.
	ReasonIncludeAttributionUnavailable = "include_attribution_unavailable"

	// ReasonSnapshotLaneDegraded: the platform reported this control's
	// snapshot lane as a FAILED collection (degraded_fields), so its absence
	// is not evidence of an honestly-empty setting. Distinct from an absent
	// lane the platform vouches for, which a control may legitimately FAIL
	// against.
	ReasonSnapshotLaneDegraded = "snapshot_lane_degraded"

	// ReasonLaneNotServed: the snapshot in hand does not carry this
	// control's data, and the runner's CI_JOB_TOKEN cannot fetch it either.
	//
	// Distinct from ReasonSnapshotLaneDegraded, which says a collection was
	// attempted and FAILED. This one says the data was never on offer:
	// either the contract carries no such lane at all
	// (controlsWithNoPlatformLane), or this deployment's snapshot predates
	// the lane the contract has since grown (lanesWhoseAbsenceIsNotServed).
	// Nothing is broken in either case, and telling an operator their
	// collection failed would send them looking for a fault that is not
	// there.
	ReasonLaneNotServed = "lane_not_served"

	// ReasonIncludeResolutionFailed: at least one include could not be
	// resolved this run, so both the include list and the per-job
	// attribution built from it are INCOMPLETE rather than merely absent.
	//
	// A dropped include takes its jobs with it: the jobs still appear in the
	// merged pipeline but nothing attributes them to the include that
	// contributed them, so they read as project-authored. That direction
	// fabricates findings, which is why this degrades the same controls a
	// missing attribution lane does rather than being reported as a warning
	// beside them.
	ReasonIncludeResolutionFailed = "include_resolution_failed"

	// ReasonUpstreamProbeFailed: a check against the include's SOURCE
	// project could not be completed, so the control has no evidence either
	// way.
	//
	// These probes are fail-safe: only a confirmed result sets the flag they
	// feed, and a failed probe leaves it at its zero value. That is right for
	// the flag and wrong for the report, because the zero value reads as a
	// clean answer - "this ref is not ambiguous" - that nothing established.
	ReasonUpstreamProbeFailed = "upstream_probe_failed"

	// ReasonPlatformObservationMissing: the platform served this run's
	// configuration, and served an include in it WITHOUT the facts about
	// that include - which jobs it contributed, whether its ref resolves
	// upstream as both a tag and a branch.
	//
	// Distinct from ReasonUpstreamProbeFailed, which names a check this run
	// made and could not complete. Nothing was attempted here: those facts
	// come from the include's SOURCE project, which the platform reads and a
	// pipeline job holding only its own credentials cannot. The two reasons
	// send an operator to different places - a token and a permission for
	// one, what the platform has collected for the other - so collapsing
	// them costs the message its only useful half.
	ReasonPlatformObservationMissing = "platform_observation_missing"

	// ReasonRawConfigUnavailable: the project's own UNMERGED CI file could
	// not be read, though the merged pipeline was obtained anyway.
	//
	// The merged document answers almost every rule, so the run is still
	// worth having. Two controls compare the pre-merge file against it, and
	// both fail silently without it rather than loudly: an unread root
	// yields no hardcoded jobs and no local variables, which reads as
	// nothing to report.
	ReasonRawConfigUnavailable = "raw_config_unavailable"

	// ReasonCollectionFailed: a collection this run makes ITSELF could not
	// be completed, so the control that reads it has no data.
	//
	// Distinct from the snapshot reasons above, which describe a lane the
	// PLATFORM could not fill. This one applies in every mode, because a
	// token without the scope for one endpoint is not a platform-mode
	// condition.
	ReasonCollectionFailed = "collection_failed"

	// ReasonConfigRequired: the control is enabled but none of its
	// substantive configuration fields is set, so it asserts nothing
	// (getplumber/plumber#459, platform decision-queue row 19: honest
	// not_evaluable, never a vacuous pass). Which controls can be in this
	// state is authored truth (configuration.ControlMeta.RequiresConfig);
	// which fields count is the catalog's own reflected schema.
	ReasonConfigRequired = "config_required"

	// ReasonLaneNotCollected is the reason a control could not be evaluated
	// because the data collection it reads was never PERFORMED this run.
	//
	// It is the per-policy counterpart of the collection gates: collection
	// is driven by the union of the resolved policies' configurations
	// (platform decision row 62), and if a control still ends up enabled by
	// a policy while its lane was not collected, the honest answer is that
	// nothing was evaluated. The alternative is the vacuous pass this whole
	// file exists to prevent: zero findings over data nobody fetched.
	ReasonLaneNotCollected = "lane_not_collected"

	// ReasonPolicyEvaluationFailed marks a control whose Rego policy failed
	// to evaluate (an engine error such as eval_conflict_error, #489). The
	// run is degraded with a reason naming the policy; every other control
	// keeps its own status and findings.
	ReasonPolicyEvaluationFailed = "policy_evaluation_failed"

	// ReasonSnapshotLacksMergeGates marks ISSUE-506 when a policy expects
	// pipelinesMustSucceed or allThreadsMustBeResolved, the platform snapshot
	// predates a gate it expects (no value was read), and nothing else
	// deviates: a pass cannot be claimed while an expected gate went
	// unchecked (I5). Real deviations of the settings that were read are
	// still reported. It clears when the snapshot refreshes.
	ReasonSnapshotLacksMergeGates = "snapshot_lacks_merge_gates"

	// ReasonCapabilityUndeclared marks jobsMustRunOnAuthorizedRunners when
	// its appliesTo names a capability the run's effective capability list
	// does not declare (a typo, or a platform list without the built-in
	// secrets_access): no job can carry it, so the control would pass every
	// job without checking one.
	ReasonCapabilityUndeclared = "capability_undeclared"
)

// controlsRequiringIncludeAttribution lists the GitLab controls whose
// verdict depends on per-include attribution, not merely on the merged
// pipeline. Attribution comes only from the git host's config-merge
// response; a merged YAML document alone does not carry where each job or
// include came from.
//
// It reaches the rules two ways, and BOTH belong here:
//
//   - input.pipeline.includes — the include list itself, for the "is this
//     include pinned / up to date / colliding" checks. Without attribution
//     the list is empty and those controls find nothing: a silent pass.
//   - job.originKind and job.overridden — per-JOB attribution, built from
//     the same include list. Without it every job pulled in by a component
//     or template is indistinguishable from one the project authored, and
//     is classified "hardcoded". That direction produces FALSE POSITIVES,
//     not silent passes: an upstream template job that legitimately ships
//     `when: never` reads as the project having tampered with it. Measured
//     on a real project, dropping attribution turned 1 hardcoded job into
//     9 and invented 7 ISSUE-410 findings that a standalone run of the
//     same commit did not produce.
//
// TestControlsRequiringIncludeAttributionMatchesPolicies derives this same
// set from the policy sources and fails if the two drift.
var controlsRequiringIncludeAttribution = []string{
	"componentMustComeFromAuthorizedSources",
	"externalRefsMustNotCollide",
	"includesMustBeUpToDate",
	"includesMustNotUseForbiddenVersions",
	"pipelineMustIncludeComponent",
	"pipelineMustIncludeTemplate",
	"pipelineMustNotIncludeHardcodedJobs",
	"securityJobsMustNotBeWeakened",
}

// MarkNotEvaluable records that a control could not be evaluated this run
// and why. The FIRST reason recorded for a control wins: the earliest lane
// to come up empty is the most specific explanation, and a later, broader
// failure should not overwrite it.
//
// The one exception is a policy-failure mark (ReasonPolicyEvaluationFailed,
// #489), which is recorded before any data lane is examined and is the
// weakest claim: it says one of the control's modules did not run, not
// that the data was missing. A data-lane reason recorded later replaces
// it, so DropNotEvaluableFindings drops the control's findings exactly as
// it would have without the policy failure.
func (r *AnalysisResult) MarkNotEvaluable(controlName, reason string) {
	if r == nil || controlName == "" {
		return
	}
	if r.NotEvaluable == nil {
		r.NotEvaluable = map[string]string{}
	}
	if existing, exists := r.NotEvaluable[controlName]; exists && existing != ReasonPolicyEvaluationFailed {
		return
	}
	r.NotEvaluable[controlName] = reason
}

// MarkIncludeAttributionUnavailable flags every control that reasons about
// include attribution as not evaluable. Used when nothing supplied
// per-include provenance for the merged configuration being evaluated: a
// snapshot that carried no includes, or a resolve response that served
// none. Attribution served for a DIFFERENT document does not count, and is
// never substituted.
func (r *AnalysisResult) MarkIncludeAttributionUnavailable(entries []ControlEntry) {
	r.markIncludeControls(entries, ReasonIncludeAttributionUnavailable)
}

// markIncludeControls flags the include-reasoning controls with reason.
// Attribution can be missing for more than one cause, and an operator needs
// to know which: a snapshot that served no includes is a platform gap,
// while an include the runner could not resolve is a credential or a
// permission on the upstream project.
func (r *AnalysisResult) markIncludeControls(entries []ControlEntry, reason string) {
	enabled := map[string]bool{}
	for _, e := range entries {
		if !e.Skipped {
			enabled[e.ControlName] = true
		}
	}
	for _, name := range controlsRequiringIncludeAttribution {
		// Skip controls the operator disabled: they were not "unevaluated",
		// they were turned off. Marking them would inflate every
		// not-evaluated count and list a disabled control in the JSON's
		// notEvaluable map as if something had gone wrong.
		if len(entries) > 0 && !enabled[name] {
			continue
		}
		r.MarkNotEvaluable(name, reason)
	}
}

// MarkMergedConfigUnavailable flags every control that reads the merged CI
// pipeline as not evaluable, with reason.
//
// The set is every GitLab control EXCEPT the ones that read a different
// source entirely: branchMustBeProtected evaluates the provider's branch
// protection API, so an unavailable CI configuration says nothing about
// it. Listing the exceptions rather than enumerating the dependents is
// deliberate — a control added later reads the merged pipeline unless it
// says otherwise, and defaulting a new control to not_evaluable when the
// config is missing is the safe direction.
func (r *AnalysisResult) MarkMergedConfigUnavailable(entries []ControlEntry, reason string) {
	for _, e := range entries {
		// A control the operator disabled was not "unevaluated", it was
		// deliberately turned off. Marking it would inflate every
		// not-evaluated count and put a disabled control in a bucket that
		// implies something went wrong.
		if e.Skipped {
			continue
		}
		if controlsIndependentOfMergedConfig[e.ControlName] {
			continue
		}
		r.MarkNotEvaluable(e.ControlName, reason)
	}
}

// MarkNoParsedWorkflow flags every GitHub control that reads the workflows
// as not evaluable when the repository's workflow files are ALL invalid
// (review of PR 560). CiValid stays true there so ISSUE-423 can report the
// files, but no workflow was parsed: an empty findings list from a control
// that reads them must not read as Passed. workflowsMustBeValid itself is
// left alone, its findings are the point. A no-op as soon as one job was
// parsed, or when no file was invalid.
func (r *AnalysisResult) MarkNoParsedWorkflow(entries []ControlEntry) {
	if r == nil || r.GitHubPipeline == nil {
		return
	}
	if len(r.GitHubPipeline.Jobs) > 0 || len(r.GitHubPipeline.InvalidWorkflows) == 0 {
		return
	}
	for _, e := range entries {
		if e.Skipped || e.ControlName == controlWorkflowsMustBeValid {
			continue
		}
		if controlsIndependentOfMergedConfig[e.ControlName] {
			continue
		}
		r.MarkNotEvaluable(e.ControlName, ReasonResolutionUnavailable)
	}
	r.DropNotEvaluableFindings()
}

// markPlatformLaneGaps records which controls platform mode's data lanes
// could not feed for this run. A no-op in standalone mode, which is the
// CLI's default: without --platform nothing here applies and no control's
// status changes.
//
// Two gaps exist, and they are different sizes:
//
//   - No merged configuration at all (the platform's snapshot anchor did
//     not match and its resolve endpoint was unavailable). Every control
//     that reads the pipeline is not_evaluable; settings-based controls are
//     unaffected and still report a real verdict.
//   - A merged configuration but no per-include attribution. The platform
//     now serves includes[] alongside a resolved merged_yaml (snapshot
//     schema v2), so this is no longer unconditional: when attribution IS
//     supplied the include-reasoning controls evaluate normally, and only a
//     snapshot that omits it degrades them.
//
// A third gap is per-lane rather than per-config: MarkDegradedSnapshotLanes
// handles the settings lanes the platform reported as failed collections,
// plus the controls its contract carries no lane for at all.
func markPlatformLaneGaps(result *AnalysisResult, conf *configuration.Configuration) {
	if conf == nil {
		return
	}
	markPlatformLaneGapsFor(result, conf, conf.PlumberConfig)
}

// markPlatformLaneGapsFor is markPlatformLaneGaps against a SPECIFIC
// control configuration rather than the run's own.
//
// Which controls get marked depends on which are enabled, and in platform
// mode that is not one question but one per policy: each policy is
// evaluated under its own control tree, and a control switched off locally
// may be switched on by a policy. Marking only against the local config
// leaves such a control unmarked, so its findings survive the drop and are
// pushed as that policy's verdict - computed over data the lane never
// supplied. That is the fabricated-findings mode this file exists to
// prevent, arriving through the per-policy path instead of the run's.
func markPlatformLaneGapsFor(result *AnalysisResult, conf *configuration.Configuration, pc *configuration.PlumberConfig) {
	if result == nil || conf == nil || !conf.PlatformRun.Engaged() {
		return
	}
	entries := GitLabControls(pc)
	result.MarkDegradedSnapshotLanes(entries, conf.PlatformRun)
	if _, available := conf.PlatformRun.MergedYAML(); !available {
		reason := conf.PlatformRun.UnavailableReason()
		if reason == "" {
			reason = ReasonResolutionUnavailable
		}
		// GitLabControls(nil) returns nothing, so a run with no loaded
		// config would mark nothing and drop nothing — an unavailable
		// resolution would then read as an all-clean pipeline. There is
		// always an effective config by this point in a real run; the
		// fallback keeps the guarantee if that ever stops being true.
		if len(entries) == 0 {
			for _, name := range controlsRequiringIncludeAttribution {
				result.MarkNotEvaluable(name, reason)
			}
		}
		result.MarkMergedConfigUnavailable(entries, reason)
	} else if !conf.PlatformRun.ConfigAndIncludesAgree() {
		// A merged configuration with no USABLE attribution alongside it.
		// Two ways that happens, and both must degrade:
		//
		//   - nothing served attribution for the document being evaluated:
		//     a snapshot-sourced config whose snapshot carried no includes,
		//     or a resolve-sourced one the endpoint served none for, or
		//   - the only attribution available describes a DIFFERENT
		//     configuration. On a digest-divergent branch MergedYAML is the
		//     branch's freshly resolved config while the snapshot's
		//     includes still describe the anchor's, and that list is never
		//     lent to it (see RunContext.Includes, which pairs each source
		//     with the attribution that belongs to it).
		//
		// Marking here is not merely withholding a verdict: without matching
		// attribution the per-job origin is WRONG, not absent, so these
		// controls would report fabricated violations rather than none.
		result.MarkIncludeAttributionUnavailable(entries)
	} else if includesFailedToResolve(result) {
		// Attribution WAS served and does describe this configuration, but
		// building the per-job half of it still needs each include resolved
		// on its own, and at least one could not be. That is the normal
		// outcome for a runner holding only a job token, which cannot reach
		// the config-merge API the resolution goes through.
		//
		// The consequence is the fabricating one, not the silent one: a
		// dropped include leaves its jobs in the merged pipeline with
		// nothing attributing them upstream, so they read as
		// project-authored and the rules keyed on that distinction fire on
		// them. Degrading here is what stops those findings being pushed.
		result.markIncludeControls(entries, ReasonIncludeResolutionFailed)
	}

	MarkOwnCollectionGaps(result, entries)
}

// MarkOwnCollectionGaps marks the controls whose OWN check could not be
// completed, independent of where the run got its configuration.
//
// Every input here comes from a collection this CLI performs itself in BOTH
// modes: a tag-vs-branch probe against an include's source project, a
// catalogue lookup for its latest version, the project's own unmerged CI
// file. None of it is platform-specific.
//
// It used to live inside the platform-gated marker, which meant a plain
// `plumber analyze` recorded these failures and then read nobody: a rate
// limit or a 403 on the source project left externalRefsMustNotCollide and
// includesMustBeUpToDate reporting a clean pass. The failures degrade ONE
// control each rather than the whole attribution set, and they happen on
// runs where everything else went fine, which is exactly why nothing else
// caught them.
func MarkOwnCollectionGaps(result *AnalysisResult, entries []ControlEntry) {
	if result == nil {
		return
	}
	markOne := func(name, reason string) {
		for _, e := range entries {
			if e.ControlName == name && e.Skipped {
				return
			}
		}
		result.MarkNotEvaluable(name, reason)
	}
	// First, because it is the most specific explanation available and
	// MarkNotEvaluable keeps the first reason. An include the platform
	// served without its observations degrades the same controls a failed
	// probe does, and an operator told "upstream probe failed" would go
	// looking at a token and a permission that were never involved.
	if observationsMissing(result) {
		result.markIncludeControls(entries, ReasonPlatformObservationMissing)
	}
	// Same reasoning, narrower scope: a version fact (component catalogue
	// listing, or a versioned project include's tag listing) the platform
	// never served affects includesMustBeUpToDate alone, and checked before
	// versionLookupsFailed below so it wins - the platform not serving a
	// fact is not the same event as this run asking for it and failing.
	if versionObservationsMissing(result) {
		markOne("includesMustBeUpToDate", ReasonPlatformObservationMissing)
	}
	if upstreamProbesFailed(result) {
		markOne("externalRefsMustNotCollide", ReasonUpstreamProbeFailed)
	}
	if versionLookupsFailed(result) {
		markOne("includesMustBeUpToDate", ReasonUpstreamProbeFailed)
	}
	if rawConfigUnavailable(result) {
		markOne("pipelineMustNotOverrideJobVariables", ReasonRawConfigUnavailable)
		markOne("pipelineMustNotIncludeHardcodedJobs", ReasonRawConfigUnavailable)
	}
	result.DropNotEvaluableFindings()
}

// MarkUnconfiguredControls flags every non-skipped RequiresConfig control whose enabled block sets
// no substantive field (#459). Runs AFTER the lane-gap marks: a lane gap is the more specific
// explanation and MarkNotEvaluable keeps the first reason.
func MarkUnconfiguredControls(result *AnalysisResult, entries []ControlEntry, pc *configuration.PlumberConfig, provider string) {
	if result == nil || pc == nil {
		return
	}
	for _, e := range entries {
		if e.Skipped {
			continue
		}
		if configuration.IsUnconfigured(pc, provider, e.ControlName) {
			result.MarkNotEvaluable(e.ControlName, ReasonConfigRequired)
		}
	}
	markUndeclaredRunnerScope(result, pc, provider)
	result.DropNotEvaluableFindings()
}

// markUndeclaredRunnerScope marks jobsMustRunOnAuthorizedRunners not evaluable
// (ReasonCapabilityUndeclared) when its appliesTo names a capability the
// run's effective list does not declare: it never passes a job it did not
// check. Nothing is marked before the pipeline's capabilities were recognized.
func markUndeclaredRunnerScope(result *AnalysisResult, pc *configuration.PlumberConfig, provider string) {
	c := pc.ControlsFor(provider).JobsMustRunOnAuthorizedRunners
	if !c.IsEnabled() {
		return
	}
	pipe := result.Pipeline
	if pipe == nil {
		pipe = result.GitHubPipeline
	}
	if pipe == nil || !pipe.CapabilitiesAnnotated {
		return
	}
	for _, name := range c.ScopeCapabilities() {
		if !slices.Contains(pipe.DeclaredCapabilities, name) {
			result.MarkNotEvaluable(controlAuthorizedRunners, ReasonCapabilityUndeclared)
			return
		}
	}
}

// upstreamProbesFailed reports whether this run failed to complete a
// tag-vs-branch lookup against an include's source project.
func upstreamProbesFailed(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		len(result.PipelineOriginData.RefProbesFailed) > 0
}

// observationsMissing reports whether the platform served an include in this
// run's configuration without the facts about it. The collector records each
// one; nothing failed, and nothing this run could have done would have
// supplied them.
func observationsMissing(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		len(result.PipelineOriginData.ObservationsMissing) > 0
}

// rawConfigUnavailable reports whether the project's own unmerged CI file
// went unread while the merged pipeline was obtained anyway.
func rawConfigUnavailable(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		result.PipelineOriginData.RawConfigUnavailable
}

// versionLookupsFailed reports whether this run failed to learn an include's
// latest upstream version - the component catalogue query or the tag listing
// on the include's source project.
func versionLookupsFailed(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		len(result.PipelineOriginData.VersionLookupsFailed) > 0
}

// versionObservationsMissing reports whether the platform served this run's
// configuration without a version fact for an include's source project -
// the component catalogue listing, or the tag listing on a versioned
// project include. Nothing failed: the platform served this run and simply
// did not carry that fact, which a pipeline job holding only its own
// project's credentials cannot go and fetch for itself.
func versionObservationsMissing(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		len(result.PipelineOriginData.VersionObservationsMissing) > 0
}

// includesFailedToResolve reports whether this run dropped an include it
// could not fetch. The collector records each one so the run can be flagged
// degraded; the same record is what tells the include-reasoning controls
// their input is incomplete.
func includesFailedToResolve(result *AnalysisResult) bool {
	return result != nil &&
		result.PipelineOriginData != nil &&
		len(result.PipelineOriginData.IncludesFailed) > 0
}

// MarkFailedCollections flags the controls whose own collection could not
// be completed, and drops their findings.
//
// It runs in EVERY mode, unlike the snapshot lane marking. The failure it
// covers is a permission, not a platform: a token that cannot list a
// project's protected branches gets an error where it expected a list, and
// an empty protection list is indistinguishable from a project that
// protects nothing - which is the exact violation branchMustBeProtected
// exists to report. Left unmarked, the loudest possible false positive
// fires on every branch the config names.
//
// The branch NAMES survive such a failure, so this is specifically about
// the protection detail; a control that reads only the branch list would
// still be evaluable.
func (r *AnalysisResult) MarkFailedCollections(entries []ControlEntry) {
	if r == nil || r.ProtectionData == nil || r.ProtectionData.BranchProtectionsKnown {
		return
	}
	enabled := map[string]bool{}
	for _, e := range entries {
		if !e.Skipped {
			enabled[e.ControlName] = true
		}
	}
	if len(entries) > 0 && !enabled[controlBranchMustBeProtected] {
		return
	}
	r.MarkNotEvaluable(controlBranchMustBeProtected, ReasonCollectionFailed)
	r.DropNotEvaluableFindings()
}

// markTagProtectionGap flags tagMustBeProtected when its collection ran but
// could not read the rules or the tags authoritatively (a token without
// scope, an instance without rulesets): the rule already abstains there, and
// this mark is what makes the control report not evaluated rather than pass,
// in a standalone run too (whose summary reads NotEvaluable, not StatusFor).
// A collection that never ran is left to the lane markers.
func markTagProtectionGap(r *AnalysisResult, entries []ControlEntry) {
	tp := r.evaluatedPipeline().TagProtectionOrNil()
	if tp == nil || tp.Known {
		return
	}
	for _, e := range entries {
		if e.ControlName == controlTagMustBeProtected && e.Skipped {
			return
		}
	}
	r.MarkNotEvaluable(controlTagMustBeProtected, ReasonCollectionFailed)
	r.DropNotEvaluableFindings()
}

// NotEvaluableReason returns the machine-readable reason this control's own
// data lane could not feed it, and whether it was marked at all.
//
// Use this, not the run-level DegradedReasons, when explaining a StatusError
// for ONE control. DegradedReasons describes the RUN, so per-control it
// either says nothing (when empty) or names an unrelated cause: a run
// degraded by a failed variables fetch would explain an unevaluable include
// control with the variables failure.
func (r *AnalysisResult) NotEvaluableReason(controlName string) (string, bool) {
	if r == nil {
		return "", false
	}
	reason, ok := r.NotEvaluable[controlName]
	return reason, ok
}

// markMergeGatesGap flags ISSUE-506 not evaluable when the config expects a
// merge gate (pipelinesMustSucceed, allThreadsMustBeResolved) the protection
// data did not read AND the control reports no deviation. A platform snapshot
// stored before the gates existed carries no value for them, and the
// projection then reads false: the evaluator leaves such a gate out of the
// comparison (omitUnreadMergeGates), so the settings that were read keep their
// real deviations, which are true whatever the unread gate holds. When nothing
// deviates, a pass cannot be claimed while an expected gate went unchecked
// (I5, no fabricated verdict in either direction), so the control is not
// evaluable, with the reason naming the gates, until the snapshot refreshes.
// Each gate is judged on its own: a snapshot carrying one serves a policy that
// expects only that one. It reads r.Findings, so it runs after the evaluation.
// A live collection reads both gates, and a nil MRSettings is the status
// lane's own case.
func markMergeGatesGap(r *AnalysisResult, conf *configuration.Configuration) {
	if r == nil || conf == nil || conf.PlumberConfig == nil || !mrSettingsControlEnabled(conf) {
		return
	}
	pd := r.ProtectionData
	if pd == nil || pd.MRSettings == nil {
		return
	}
	c := conf.PlumberConfig.GetMergeRequestSettingsMustBeCompliantConfig()
	unreadExpected := (c.PipelinesMustSucceed != nil && !pd.PipelinesMustSucceedKnown) ||
		(c.AllThreadsMustBeResolved != nil && !pd.AllThreadsMustBeResolvedKnown)
	if !unreadExpected {
		return
	}
	for _, f := range r.Findings {
		if f.Code == string(CodeMRSettingsNonCompliant) {
			return
		}
	}
	r.MarkNotEvaluable(controlMRSettings, ReasonSnapshotLacksMergeGates)
}

// DropNotEvaluableFindings removes every finding belonging to a control
// this run marked not evaluable.
//
// A control is marked when its data lane could not feed it, and a lane can
// fail in two ways: by supplying nothing, or by supplying something WRONG.
// The second is why the findings go rather than just the status. Without
// include attribution, jobs a component contributed are indistinguishable
// from ones the project wrote, so rules keyed on that distinction fire on
// upstream jobs behaving normally. Keeping those findings would push
// fabricated violations to the platform and deduct real score points for
// them.
//
// Reporting nothing for a control that could not be evaluated is the
// honest outcome, and the not_evaluable status is what carries the fact
// that it was checked at all.
func (r *AnalysisResult) DropNotEvaluableFindings() {
	if r == nil || len(r.NotEvaluable) == 0 || len(r.Findings) == 0 {
		return
	}
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		info := LookupCode(ErrorCode(f.Code))
		if info != nil {
			// A control marked because one of its policy modules failed
			// keeps the findings its OTHER modules produced: they were
			// evaluated on complete data and are genuine, only the failed
			// module's codes are missing (#489). Every other mark means the
			// data itself was missing or wrong, and the findings go.
			if reason, marked := r.NotEvaluable[info.ControlName]; marked && reason != ReasonPolicyEvaluationFailed {
				continue
			}
		}
		kept = append(kept, f)
	}
	r.Findings = kept
}

// controlsIndependentOfMergedConfig names the controls that read a project
// or repository setting rather than the merged CI pipeline, and so still
// evaluate when no merged configuration is available.
//
// A control NOT listed here is treated as pipeline-reading and degrades to
// not_evaluable without a merged configuration. That default is the safe
// direction, so a new pipeline control needs no change here; a new
// SETTINGS control does, or it will wrongly report not_evaluable on a run
// whose CI configuration was unavailable but whose settings were collected
// fine. TestControlsIndependentOfMergedConfigAreRealControls guards the
// names themselves against drift.
var controlsIndependentOfMergedConfig = map[string]bool{
	// Evaluates the provider's branch-protection API, never the pipeline.
	"branchMustBeProtected": true,
	// Read the project's CI/CD settings variables (Settings > CI/CD), not
	// the pipeline's own `variables:` block.
	"cicdVariablesMustBeProtected": true,
	"cicdVariablesMustBeMasked":    true,
	// Read the merge-request approval rules and settings APIs.
	"mergeRequestApprovalRulesMustRequireMinimumApprovals":   true,
	"mergeRequestApprovalRulesMustCoverAllProtectedBranches": true,
	"mergeRequestApprovalSettingsMustBeCompliant":            true,
	// Reads the project payload (Settings > Merge requests).
	"mergeRequestSettingsMustBeCompliant": true,
	// Reads the project's linked security policy project over GraphQL.
	"projectMustHaveSecurityPolicySource": true,
	// Reads the provider's tag protection rules and tag names. It also
	// reads the pipeline's tag triggers, but only for severity and to put
	// an untagged pattern in use: without them a finding can only be
	// understated or hidden, never invented.
	"tagMustBeProtected": true,
	// Reads the project's member listing, never the pipeline.
	"numberOfProjectMembersMustRespectQuota": true,
}

// snapshotLaneControls maps each platform snapshot lane identifier to the
// controls that read it. A lane the platform reports as DEGRADED could not
// be collected, so its controls must report not_evaluable rather than FAIL
// against a value that was guessed-empty.
//
// merged_yaml is deliberately absent: an unavailable merged configuration is
// already handled by the config-resolution path (MarkMergedConfigUnavailable),
// which knows the far larger set of pipeline-reading controls.
var snapshotLaneControls = map[string][]string{
	platform.DegradedFieldBranchProtection: {"branchMustBeProtected"},
	platform.DegradedFieldMrApprovals: {
		"mergeRequestApprovalRulesMustRequireMinimumApprovals",
		"mergeRequestApprovalRulesMustCoverAllProtectedBranches",
		"mergeRequestApprovalSettingsMustBeCompliant",
	},
	platform.DegradedFieldVariables: {
		"cicdVariablesMustBeProtected",
		"cicdVariablesMustBeMasked",
	},
	platform.DegradedFieldProjectDetails:        {"mergeRequestSettingsMustBeCompliant"},
	platform.DegradedFieldSecurityPolicyProject: {"projectMustHaveSecurityPolicySource"},
	platform.DegradedFieldMembers:               {"numberOfProjectMembersMustRespectQuota"},
	platform.DegradedFieldTagProtection:         {"tagMustBeProtected"},
}

// lanesWhoseAbsenceIsAFailure names the snapshot lanes the platform writes
// on EVERY successful collection, empty lists included. For those, an
// absent lane is never "the project has none": it is the collection not
// having completed, and its controls must abstain rather than score against
// nothing.
//
// This is not the same question degraded_fields answers, and it is not
// redundant with it. degraded_fields is only trustworthy from schema v2
// onward, so an older snapshot can be missing a lane AND report nothing
// degraded — a state that would otherwise read as a clean pass on a
// project whose branch protections were simply never collected.
//
// variables is deliberately NOT here: the platform omits it when the
// project genuinely has no CI/CD variables, which both variable controls
// should pass on. Its absence is an answer, not a gap.
var lanesWhoseAbsenceIsAFailure = map[string]bool{
	platform.DegradedFieldBranchProtection: true,
	platform.DegradedFieldMrApprovals:      true,
}

// lanesWhoseAbsenceIsNotServed names the lanes whose absence means THIS
// snapshot does not carry them at all - not that the collection failed, and
// not that the project has nothing to report.
//
// project_details and security_policy_project are the lanes the platform
// started serving on 2026-08-27; members arrived 2026-09 with the project
// member quota control; tag_protection arrived 2026-12-07, when the platform
// started serving the protected tags and tag names for tagMustBeProtected.
// A snapshot collected by an older platform (an on-prem or air-gapped
// deployment that has not refreshed since) simply has no such key, and the
// difference from lanesWhoseAbsenceIsAFailure is what the operator is told:
// nothing failed here, this deployment's snapshot predates the lane.
//
// Marking it matters because the alternative is an abstention with no
// reason at all. The verdict is honest either way - StatusFor reports
// not_evaluable from a nil projection - but two surfaces read
// result.NotEvaluable rather than StatusFor: the terminal report's
// "Not evaluated" bucket (cmd/analyze_shared.go) and the push's
// not_evaluable reason (cmd/platform_push.go). Without an entry the control
// renders as an ordinary control with zero findings and the platform is
// sent a status with no explanation.
var lanesWhoseAbsenceIsNotServed = map[string]bool{
	platform.DegradedFieldProjectDetails:        true,
	platform.DegradedFieldSecurityPolicyProject: true,
	platform.DegradedFieldMembers:               true,
	platform.DegradedFieldTagProtection:         true,
}

// laneUnusableReason names why a snapshot lane cannot feed its controls this
// run, or "" when it can.
//
// The three answers are different facts about the platform, and the CLI
// reports which one it is rather than collapsing them:
//
//   - DEGRADED: the platform tried and the collection failed.
//   - ABSENT from a lane the platform writes on every success: the
//     collection did not complete either, so it is the same answer
//     (lanesWhoseAbsenceIsAFailure).
//   - ABSENT from a lane this snapshot's platform version never served:
//     nothing failed, the data was never on offer (lanesWhoseAbsenceIsNotServed).
func laneUnusableReason(run *platform.RunContext, lane string) string {
	switch {
	case run.LaneDegraded(lane):
		return ReasonSnapshotLaneDegraded
	case !run.LaneMissing(lane):
		return ""
	case lanesWhoseAbsenceIsAFailure[lane]:
		return ReasonSnapshotLaneDegraded
	case lanesWhoseAbsenceIsNotServed[lane]:
		return ReasonLaneNotServed
	}
	return ""
}

// controlsWithNoPlatformLane names controls the platform snapshot carries no
// data for at all. They are not degraded and not empty: the lane does not
// exist, so in platform mode there is nothing they could honestly evaluate
// against and they must say so rather than pass.
//
// It is EMPTY today, and that is the point of keeping the mechanism. It has
// been empty before, and entries written off on the strength of a contract
// that had moved on were wrong. projectMustHaveSecurityPolicySource and
// mergeRequestSettingsMustBeCompliant were written off while the platform
// had served security_policy_project and project_details since 2026-08-27
// (the eight merge settings since 2026-08-28), and the CLI kept reporting
// lane_not_served over data it was already being sent. tagMustBeProtected
// (#398) was the third: it sat here until the platform started serving the
// tag_protection lane on 2026-12-07. All three now read their lane through
// snapshotLaneControls above, which reports ReasonSnapshotLaneDegraded when
// the platform says the collection FAILED and ReasonLaneNotServed when this
// snapshot simply predates the lane (lanesWhoseAbsenceIsNotServed), instead
// of writing them off unconditionally.
//
// A control served by neither lane on ANY platform version belongs here
// rather than being left to abstain unexplained: that is what makes it
// visible as a platform ask instead of a mystery. It carries the same
// ReasonLaneNotServed, for the same reason - the data was never on offer.
// Whatever is added, check first that the contract has not already grown
// the lane.
var controlsWithNoPlatformLane = map[string]string{}

// MarkDegradedSnapshotLanes flags the controls whose platform snapshot lane
// failed collection, plus the controls the snapshot has no lane for at all.
//
// This is the distinction the CLI could not previously make. Before the
// platform served degraded_fields, an absent lane could equally mean "this
// project genuinely has no branch protections" (a real violation a control
// SHOULD fail on) or "the collection blew up". Failing on the first and
// abstaining on the second are both correct; guessing between them is not.
func (r *AnalysisResult) MarkDegradedSnapshotLanes(entries []ControlEntry, run *platform.RunContext) {
	if r == nil || !run.Engaged() {
		return
	}
	enabled := map[string]bool{}
	for _, e := range entries {
		if !e.Skipped {
			enabled[e.ControlName] = true
		}
	}
	mark := func(name, reason string) {
		if len(entries) > 0 && !enabled[name] {
			return
		}
		r.MarkNotEvaluable(name, reason)
	}
	for lane, controls := range snapshotLaneControls {
		reason := laneUnusableReason(run, lane)
		if reason == "" {
			continue
		}
		for _, name := range controls {
			mark(name, reason)
		}
	}
	for name, reason := range controlsWithNoPlatformLane {
		mark(name, reason)
	}
	if branchListLostOnTheWire(r) {
		mark("branchMustBeProtected", ReasonSnapshotLaneDegraded)
	}
}

// branchListLostOnTheWire reports whether the branch-protection lane
// arrived carrying no branch NAMES.
//
// Every real project has at least one branch, so an empty name list is not
// a fact about the project - it is the lane not having survived. There is a
// known way for that to happen: the platform stores the collector's Go
// slices, a nil slice marshals to JSON `null`, and the context endpoint
// decodes into pointer fields tagged omitempty, so a null list is re-served
// with its key ABSENT. The lane then looks present and well-formed while
// carrying nothing.
//
// It matters which way this fails. With no names, buildBranches produces no
// branches, the rule iterates an empty list and the control passes - a
// project whose protections could not be read is certified compliant. This
// is the only lane where emptiness is impossible rather than merely
// unlikely, which is why the guard is here and not a general rule.
func branchListLostOnTheWire(r *AnalysisResult) bool {
	return r != nil && r.ProtectionData != nil && len(r.ProtectionData.Branches) == 0
}

// ReEvaluateForConfig re-runs the rule engine over the pipeline this run
// already collected, under a DIFFERENT control configuration, and returns
// the findings plus the score they produce.
//
// It exists for platform mode's per-policy evaluation. The platform serves
// each policy its own control parameters, and a policy's verdict has to come
// from its own parameters: reporting a finding computed under policy A's
// config while claiming policy B's effective config is a false positive
// under B, not merely an imprecise label.
//
// Nothing is re-collected. The IR is the one the run already built, so this
// costs a rule evaluation (two under scoring-v4, which also re-evaluates
// the situation facts) and no git-host traffic. A run with no retained
// pipeline (the GitHub path, or a limited analysis that never built one)
// returns ok=false and the caller keeps the run's own verdict rather than
// inventing an empty one.
func ReEvaluateForConfig(
	result *AnalysisResult,
	conf *configuration.Configuration,
	provider string,
	pc *configuration.PlumberConfig,
) (scoped *AnalysisResult, score PlumberScoreResult, ok bool) {
	if result == nil || conf == nil || pc == nil {
		return nil, PlumberScoreResult{}, false
	}
	// The two providers keep their IR in different fields, so reading
	// result.Pipeline directly made this a silent no-op for every GitHub
	// run: ok=false, and the caller quietly kept the LOCAL config's verdict
	// while still labelling it with this policy's effective_config. Platform
	// mode runs for GitHub too (cmd/analyze_shared.go wires it for both), so
	// that mislabelled every GitHub policy carrying its own control tree.
	pipeline := result.evaluatedPipeline()
	if pipeline == nil {
		return nil, PlumberScoreResult{}, false
	}
	// evaluatePolicies reads the controls off conf.PlumberConfig, so swap in
	// the policy's config for the duration of this evaluation. The copy is
	// shallow and local: the caller's Configuration is never mutated.
	scopedConf := *conf
	scopedConf.PlumberConfig = pc

	found, failures := evaluatePolicies(l.WithField("scope", "per-policy"), &scopedConf, provider, pipeline)

	// The same honesty rules the run applied must apply here, or a policy's
	// verdict would include findings the run itself withheld as unevaluable.
	scopedResult := *result
	scopedResult.Findings = found
	scopedResult.NotEvaluable = nil
	for k, v := range result.NotEvaluable {
		// The merge-gate gap and an appliesTo naming an undeclared
		// capability are decided per policy below, from its own config:
		// the run's mark came from the local configuration.
		if v == ReasonSnapshotLacksMergeGates || v == ReasonCapabilityUndeclared {
			continue
		}
		scopedResult.MarkNotEvaluable(k, v)
	}
	// A policy module that failed under this configuration degrades this
	// policy's verdict the same way it degrades the run's (#489); the
	// scoped copy keeps its own reasons and marks, the run's are untouched.
	scopedResult.DegradedReasons = append([]string(nil), result.DegradedReasons...)
	// The "could not be parsed" reason is a verdict about THIS policy's
	// own control tree, not the run's: the run's copy above is right for
	// every other cause but this one, which this policy's own
	// workflowsMustBeValidActive answer overrides (#517 fix round 2),
	// the same way the ISSUE-423 findings already followed it through
	// evaluatePolicies above.
	if provider == configuration.ProviderGitHub {
		applyInvalidWorkflowDegradedForPolicy(&scopedResult, len(pipeline.InvalidWorkflows), workflowsMustBeValidActive(&scopedConf))
	}
	applyPolicyFailures(&scopedResult, failures)
	// Tier caveats are a statement about a CONTROL, so they belong to the
	// policy that enables it, not to the run. Inherited from the run they
	// were computed against the local configuration: a policy enabling an
	// approval-rule control got no caveat, and one that disables it got
	// someone else's (row 62). Every predicate reads only the config and
	// the collected data, both of which are in hand here. This must run
	// before the marking steps below, which read these caveats via
	// StatusFor once the scoped result reaches a renderer.
	scopedResult.ApprovalRulesTierCaveat = approvalRulesTierCaveatApplies(&scopedConf, result.ProtectionData)
	scopedResult.MRApprovalSettingsTierCaveat = mrApprovalSettingsTierCaveatApplies(&scopedConf, result.ProtectionData)
	scopedResult.MRSettingsPremiumCaveatFields = mrSettingsPremiumFieldsNeedingUpgrade(&scopedConf, result.ProtectionData)
	scopedResult.SecurityPolicyTierCaveat = securityPolicyTierCaveatApplies(&scopedConf, result.SecurityPolicyData)
	// The GitHub stats are the denominators every GitHub control's status
	// and header are read from, and they are derived from the CONFIG
	// (trusted owners, forbidden tags, security-job patterns). Sharing the
	// run's pointer meant a policy's controls were judged against another
	// configuration's denominators (row 62). Recomputed from the same IR:
	// no collection, one walk per distinct policy configuration.
	if provider == configuration.ProviderGitHub {
		scopedResult.GitHubStats = AggregateGitHubStats(pipeline, pc)
	}
	// Inheriting the run's marks is not enough. Every marker skips controls
	// the config it was given had DISABLED, and the run's marks were
	// computed against the LOCAL config. A control this policy enables and
	// the local config does not was therefore never marked, so its findings
	// would survive the drop below and be pushed as this policy's verdict -
	// computed over a lane that supplied nothing. Re-marking against the
	// policy's own controls closes that, and MarkNotEvaluable is
	// first-reason-wins so the run's own reasons are never overwritten.
	if provider == configuration.ProviderGitLab {
		markPlatformLaneGapsFor(&scopedResult, &scopedConf, pc)
	}
	// An enabled-but-unconfigured control (#459) asserts nothing under ANY config, but which
	// control that is depends on the policy's own tree just like the lane gaps above: the same
	// re-marking is needed here, against the policy's own entries, or a control this policy
	// leaves unconfigured would be scored as a vacuous pass instead of not_evaluable.
	var entries []ControlEntry
	switch provider {
	case configuration.ProviderGitLab:
		entries = GitLabControls(pc)
	case configuration.ProviderGitHub:
		entries = GitHubControls(pc)
	}
	MarkUnconfiguredControls(&scopedResult, entries, pc, provider)
	// The run marked a failed tag read only against the local config.
	markTagProtectionGap(&scopedResult, entries)
	// Likewise the merge gates a snapshot may predate, against this policy's own expectations
	// and its own findings (the evaluation above already left unread gates out).
	markMergeGatesGap(&scopedResult, &scopedConf)
	// Every workflow file invalid: this policy's own workflow controls had
	// nothing parsed to judge either (review of PR 560).
	if provider == configuration.ProviderGitHub {
		scopedResult.MarkNoParsedWorkflow(entries)
	}
	// Collection is gated, so a control this policy enables whose lane was
	// never collected has nothing to report: mark it rather than let an
	// empty findings list read as a pass (row 62). This is the arm GitHub
	// was missing entirely - markPlatformLaneGapsFor above is GitLab-only
	// by design, and GitHub's branch control passed vacuously without it.
	MarkUncollectedLanes(&scopedResult, entries, provider)
	// mise-en-place is not in entries (it is not a provider control), so
	// its gap is marked against this policy's own mise block: a policy
	// that turns mise on over a scan nobody read gets not_evaluated, not a
	// pass.
	markPackageManagersGap(&scopedResult, pc)
	scopedResult.DropNotEvaluableFindings()
	// The counters must describe the findings that survive the drop above,
	// so this runs after it: the per-control counts on GitHubStats have to
	// match the SCOPED findings this policy actually reports, not whatever
	// the run computed under its own config (row 62).
	if provider == configuration.ProviderGitHub {
		ApplyGitHubFindingCounts(scopedResult.GitHubStats, scopedResult.Findings)
	}

	// #447: these findings are fresh out of evaluatePolicies and still carry
	// whatever File the rule engine reported (a GitHub-style absolute path
	// via job.OriginFile, say) - NOT yet the repo-relative form the run-level
	// path produces via cmd/analyze_shared.go's own StampFingerprints call.
	// The platform hashed the STAMPED (repo-relative) file of the finding it
	// was pushed, so matching against these findings before stamping them
	// the same way would compare against a different identity and never
	// match. Stamping here also fills Fingerprint, which a per-policy push
	// previously sent empty.
	opaengine.StampFingerprints(scopedResult.Findings, conf.GitRepoRoot)
	if conf.PlatformRun != nil && conf.PlatformRun.Context != nil {
		MarkDismissed(scopedResult.Findings, conf.PlatformRun.Context.DismissedIssues)
	}

	// ComputeScoreForProfile runs scoring-v3's per-distinct-identity-per-code
	// count (the same rule AggregateIssueCodeCounts applies to the
	// run-level score, so a policy's own score and the platform's recompute
	// over the same findings never disagree) or scoring-v4's attack-path
	// formula, whichever ScoreProfile names; both read scopedResult.Findings,
	// so the per-policy score and the run's score are always the same
	// formula.
	//
	// The whole scoped result is returned, not just its findings. The marks
	// computed just above are what StatusFor reads to report a control as
	// not_evaluable, and DropNotEvaluableFindings has already removed the
	// findings they cover. Returning findings alone left the caller holding
	// an empty list and the RUN's marks, so a control this policy enables
	// over a dead lane was pushed as `pass` - the drop making it look clean
	// rather than making it honest.
	//
	// Under scoring-v4 a policy is a run of its own: its score is the full
	// v4 score over its own findings (paths, situation facts, best fix),
	// and its findings carry the story of THOSE paths. The paths the copy
	// inherited from the run are the local configuration's, so they are
	// dropped before scoring rather than read by anything here.
	scopedResult.Paths = nil
	// The situation the copy inherited is the run's too, evaluated against
	// the local configuration, while the facts read the same config keys as
	// the controls (the publish actions and scripts): a policy's findings
	// priced against another config's facts miss an impact their own facts
	// prove, or count one they do not. Re-evaluated from the same IR under this
	// policy's config: one more Rego evaluation per policy, no collection.
	// The run's own situation warnings are dropped first so this policy's
	// v3 fallback follows its own evaluation, not the run's.
	if ScoreProfile == "v4" {
		scopedResult.Warnings = withoutSituationWarnings(result.Warnings)
		attachSituation(l.WithField("scope", "per-policy"), &scopedConf, provider, pipeline, &scopedResult)
	}
	score = ComputeScoreForProfile(ScoreProfile, &scopedResult)
	// Gated on the computed score, never on the bare ScoreProfile: a v4
	// request that fell back to v3 leaves every finding as the registry and
	// the engine produced it.
	if score.ProfileID == PlumberScoreProfileIDV4 {
		AnnotateFindingsV4(&scopedResult)
	}
	return &scopedResult, score, true
}

// withoutSituationWarnings returns a fresh copy of warnings without the two
// a situation evaluation decides ("situation facts unavailable: ..." and
// the v3 fallback notice), so a per-policy result can record its own.
func withoutSituationWarnings(warnings []string) []string {
	var out []string
	for _, w := range warnings {
		if strings.HasPrefix(w, "situation facts unavailable:") || w == contextualScoreUnavailableWarning {
			continue
		}
		out = append(out, w)
	}
	return out
}

// evaluatedPipeline returns the normalized IR this run built, from whichever
// field the provider that produced it uses. GitLab writes result.Pipeline and
// GitHub writes result.GitHubPipeline; exactly one is ever set.
func (r *AnalysisResult) evaluatedPipeline() *ir.NormalizedPipeline {
	if r == nil {
		return nil
	}
	if r.Pipeline != nil {
		return r.Pipeline
	}
	return r.GitHubPipeline
}
