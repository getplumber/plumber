package control

import (
	"github.com/getplumber/plumber/gitlab"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/sirupsen/logrus"
)

var l = logrus.WithField("context", "control")

// StatLine is a single labelled metric rendered above a control's findings
// block in the terminal output. Label is the display name; Value is a
// pre-formatted string (plain int, percentage, …).
type StatLine struct {
	Label string
	Value string
}

// AnalysisResult holds the complete result of a pipeline analysis
type AnalysisResult struct {
	// Project information
	ProjectPath   string `json:"projectPath"`
	ProjectID     int    `json:"projectId"`
	DefaultBranch string `json:"defaultBranch"`
	// AnalyzeBranch is the branch the analysis actually ran against
	// (--branch or the project's default). May differ from DefaultBranch.
	AnalyzeBranch string `json:"analyzeBranch,omitempty"`
	// HeadCommitSha is the head SHA of the analyzed branch, when known.
	// Used to build stable remote source links so that, even if the
	// branch moves later, links in the artifact still point at the
	// exact code that produced the finding. Empty when the SHA could
	// not be resolved (e.g. local-only runs without a fetched HEAD).
	HeadCommitSha string `json:"headCommitSha,omitempty"`

	// ArtifactCommitSHA and ArtifactRef are the resolved analyzed commit and
	// its branch/tag, computed once at output time and read by every artifact
	// writer so the JSON report, PBOM, SARIF and OCSF all report the same
	// commit the same way (#443). ArtifactCommitSHA is the resolved SHA, never
	// the literal "HEAD" placeholder (empty when nothing real resolved). They
	// are json:"-" because each writer places them in its own schema slot
	// (the report's headCommitSha, SARIF's versionControlProvenance, ...),
	// never as raw fields on the marshaled result.
	ArtifactCommitSHA string `json:"-"`
	ArtifactRef       string `json:"-"`
	// ArtifactRepoURI is the analyzed project's web URL, carried so SARIF's
	// versionControlProvenance can name the repository the commit belongs to
	// (repositoryUri is required there). Empty when it cannot be derived.
	ArtifactRepoURI string `json:"-"`

	// AnalyzedCIConfig is the CI configuration this run actually evaluated:
	// for GitLab the resolved merged pipeline, for GitHub each scanned
	// workflow file (#443). It carries a json tag so it appears in the JSON
	// report, and only there: no other artifact marshals the result whole.
	AnalyzedCIConfig *AnalyzedCIConfig `json:"analyzedCiConfig,omitempty"`

	// CI configuration status
	CiValid        bool     `json:"ciValid"`
	CiMissing      bool     `json:"ciMissing"`
	CiErrors       []string `json:"ciErrors,omitempty"` // Specific CI config errors from GitLab
	CIConfigSource string   `json:"ciConfigSource"`     // "local" or "remote"

	// Pipeline origin data
	PipelineOriginMetrics *PipelineOriginMetricsSummary `json:"pipelineOriginMetrics,omitempty"`

	// Pipeline image data
	PipelineImageMetrics *PipelineImageMetricsSummary `json:"pipelineImageMetrics,omitempty"`

	// Findings from the Rego/OPA rule engine. Single source of truth
	// for compliance results since all legacy Go controls were retired.
	Findings []opaengine.Finding `json:"findings,omitempty"`

	// Raw collected data (not included in JSON output, used for PBOM generation
	// and for the per-control aggregated stats block printed under each
	// control header in the terminal output).
	PipelineImageData  *gitlab.GitlabPipelineImageData      `json:"-"`
	PipelineOriginData *gitlab.GitlabPipelineOriginData     `json:"-"`
	ProtectionData     *gitlab.GitlabProtectionAnalysisData `json:"-"`
	// VariablesData records the settings-variable collection for the
	// cicdVariablesMustBe* controls. Set only after the collection ran;
	// nil (never ran) or Known=false (401/403) makes those controls
	// report not-evaluable rather than a false pass (see StatusFor).
	VariablesData *gitlab.GitlabVariablesAnalysisData `json:"-"`

	// SecurityPolicyData is the security-policy linkage collection, retained
	// for the same reason ProtectionData and VariablesData are: the
	// per-policy evaluation recomputes this control's tier caveat against
	// the POLICY's configuration, and the two booleans below cannot answer
	// "is a policy project linked" on their own (row 62).
	SecurityPolicyData *gitlab.SecurityPolicyData `json:"-"`
	// MembersData is the project members collection for the
	// numberOfProjectMembersMustRespectQuota control. nil (never ran) or
	// Known=false (403/404, page cap, degraded lane) makes the control
	// report not-evaluable rather than a false pass (see StatusFor).
	MembersData *gitlab.GitlabMembersAnalysisData `json:"-"`

	// SecurityPolicyEvaluable is true when the security policy project linkage
	// was read authoritatively (a successful GraphQL read). False when it could
	// not be read (auth error, or the field is unavailable on the instance), so
	// StatusFor reports projectMustHaveSecurityPolicySource (ISSUE-601) as
	// not-evaluable rather than a false pass.
	SecurityPolicyEvaluable bool `json:"-"`

	// SecurityPolicyTierCaveat is set when the security-policy control ran, the
	// linkage was read, and NO policy project is linked — the tier-ambiguous
	// case (Ultimate-only feature; a non-Ultimate project cannot link one, an
	// Ultimate project may have left it unset). Renderers surface a conditional
	// caveat next to ISSUE-601.
	SecurityPolicyTierCaveat bool `json:"-"`

	// GitHubStats holds per-control denominators computed from the
	// GitHub IR after a GitHub analysis. Used by the GitHub renderer
	// to produce per-control stats blocks ("Total Images: 19,
	// Pinned By Digest: 1, …") and per-control compliance
	// percentages, matching the GitLab output structure. Nil on the
	// GitLab path.
	GitHubStats *GitHubAnalysisStats `json:"-"`

	// Pipeline is the normalized IR this run evaluated (GitLab path). It is
	// retained so a per-policy evaluation can re-run the rules over the same
	// collected data under different parameters: the platform serves each
	// policy its OWN control config, and a policy's verdict must come from
	// its own config rather than from whichever one happened to run first.
	// Nil on the GitHub path, which has GitHubPipeline below.
	Pipeline *ir.NormalizedPipeline `json:"-"`

	// Situation carries the per-job situation facts (trigger facts,
	// privilege, impact, feeds) derived from the pipeline, for the later contextual
	// score to read. Not user-visible: it never serializes and nothing
	// downstream of the report changes because of it.
	Situation *Situation `json:"-"`

	// Paths is set by ComputeScoreForProfile under scoring-v4: the attack
	// paths assembled from Findings and Situation, kept on the result for
	// the outputs that read them. Unset under scoring-v3. Not user-visible
	// on this type: it never serializes, the same way Situation above does
	// not.
	Paths []AttackPath `json:"-"`

	// GitHubPipeline is the normalized IR produced by the GitHub
	// collector, retained on the result so legacy JSON / PBOM /
	// CycloneDX builders can read images, action references, and
	// per-branch protection details without re-running the gitlab.
	// Nil on the GitLab path.
	GitHubPipeline *ir.NormalizedPipeline `json:"-"`

	// Warnings holds non-fatal "could not verify" messages from the run,
	// e.g. a known-CVE check skipped because an action's pinned commit
	// could not be resolved to a version (tag list blocked by an org IP
	// allow list, rate limit, or network). Surfaced in the terminal,
	// JSON, SARIF and GLSAST output, and gated by --fail-warnings (exit
	// 3) so a degraded check is visible instead of silently passing.
	Warnings []string `json:"warnings,omitempty"`

	// UnexpandedActions lists the action references the nested resolution
	// could not expand (GitHub only, spec 2026-10-16 section 7): budget,
	// fetch, expression or api_disabled.
	UnexpandedActions []ir.UnexpandedAction `json:"unexpandedActions,omitempty"`

	// ApprovalRulesTierCaveat is set when an MR approval-rule control ran but
	// the GitLab approvals API returned zero rules — the ambiguous case where
	// the project is either on GitLab Free (feature unavailable, API returns an
	// empty list) or on Premium/Ultimate with no rules configured. The API
	// gives no tier signal to tell them apart, so renderers surface a
	// Premium/Ultimate caveat next to ISSUE-502/504 rather than presenting the
	// result as authoritative.
	ApprovalRulesTierCaveat bool `json:"-"`

	// MRApprovalSettingsTierCaveat is set when the MR approval-settings control
	// ran and the project has no approval protection in effect — the GitLab-Free
	// signature (the feature does not exist there and the API 200-defaults every
	// protection off, which the operator cannot change). The settings API gives
	// no other tier signal, so renderers surface a Premium/Ultimate caveat next
	// to ISSUE-503 advising the operator to disable the control if they are on
	// Free. Any single protection being active proves a paid tier and clears it.
	MRApprovalSettingsTierCaveat bool `json:"-"`

	// MRSettingsPremiumCaveatFields lists the Premium/Ultimate MR-setting
	// expectations (mergePipelinesEnabled, mergeTrainsEnabled) that read as OFF
	// while the config expects them ON. These features require a paid tier, and
	// the project payload gives no tier signal, so an OFF read is ambiguous: a
	// Free project that cannot enable them, or a paid project that left them off
	// (a real misconfiguration). Non-empty => renderers surface a CONDITIONAL
	// caveat next to ISSUE-506 (disable the expectation if on Free; enable the
	// feature if on a paid tier) rather than asserting the tier either way.
	MRSettingsPremiumCaveatFields []string `json:"-"`

	// DataCollectionDegraded is set when a collection or enrichment step
	// failed mid-run, so the analysis ran on incomplete data: a GitLab
	// merged-CI fetch that timed out (empty pipeline), or a GitHub run
	// where some workflow files or the branch-protection fetch could not
	// be retrieved. When true the renderer withholds the letter-score
	// banner and marks the un-collected controls "not evaluated" instead
	// of presenting missing data as 100% compliant (#220). Distinct from
	// CiMissing, which is the legitimate "this project has no CI config"
	// state and is not degraded.
	DataCollectionDegraded bool `json:"dataCollectionDegraded,omitempty"`
	// NestedActionsBudgetExceeded is set when the nested actions resolution
	// stopped at its container budget (monorepo spec 2026-10-16 R3): the
	// closure is incomplete, which a platform push names among its missing
	// fields (actions_closure). Never serialised, the degraded reason says it.
	NestedActionsBudgetExceeded bool `json:"-"`

	// DegradedReasons lists the human-readable collection/enrichment
	// failures behind DataCollectionDegraded (e.g. "3 workflow file(s)
	// could not be fetched", "branch protection could not be fetched").
	// Surfaced as a caveat in the terminal. Empty when not degraded.
	DegradedReasons []string `json:"degradedReasons,omitempty"`

	// NotEvaluable maps a control name to the machine-readable reason its
	// verdict could not be established this run, for controls whose data
	// lane supplied nothing while the rest of the run evaluated normally.
	//
	// It exists because DegradedReasons above is all-or-nothing: any entry
	// turns EVERY control into an error. A lane split — where one source is
	// unavailable and the others are fine — has to say so per control, or
	// the unavailable lane either hides (a silent pass over data nobody
	// collected) or wrongly discredits every other control's verdict.
	//
	// A control listed here reports not_evaluable instead of passing. Real
	// findings still win: a control that DID fire is failed, because a
	// violation found on partial data is still a violation.
	NotEvaluable map[string]string `json:"notEvaluable,omitempty"`

	// CollectedLanes records which GATED data collections this run actually
	// performed, keyed by the lane names in collection_scope.go. A gate that
	// did not fire leaves its lane absent, and the per-policy path then
	// marks the controls reading that lane not_evaluable with
	// lane_not_collected rather than letting an empty result read as a pass
	// (platform decision row 62). True as soon as the collection ran, from
	// the platform's snapshot or from the git host: what matters here is
	// whether the data was sought at all, not whether it arrived.
	CollectedLanes map[string]bool `json:"-"`
}

// PinnedViaImmutableRelease is the reason an ISSUE-701 ref that is not a
// commit SHA still counts as pinned: its tag is backed by an immutable
// GitHub release.
const PinnedViaImmutableRelease = "immutable_release"

// PinnedViaWorkflowLockfile is the reason a step ref that is not a commit
// SHA still counts as pinned: the scanned branch commits a workflow
// lockfile (.github/workflows/actions.lock) and the runner executes the
// commit it records (#542). Never set on a reusable-workflow call.
const PinnedViaWorkflowLockfile = "workflow_lockfile"

// PinnedRef is one `uses:` reference (a step's, or a job-level
// reusable-workflow call's) that ISSUE-701 accepted as pinned without a
// commit SHA, PinnedVia saying why. Line is 0 for a reusable-workflow call.
type PinnedRef struct {
	Job       string
	Uses      string
	Line      int
	PinnedVia string
}

// GitHubAnalysisStats holds per-control aggregations computed by
// AggregateGitHubStats from the normalized pipeline IR. Each field
// corresponds to a denominator/numerator pair used by the renderer
// to display "(X.X% compliant)" headers and stats blocks like the
// GitLab side. All fields are pre-aggregated counts — the renderer
// does not walk the IR again.
type GitHubAnalysisStats struct {
	// Actions pinning (ISSUE-701).
	ActionRefsTotal    int
	ActionRefsUnpinned int
	ActionRefsExempt   int
	// ActionRefsImmutableRelease lists the tag refs ISSUE-701 accepted
	// because the tag is backed by an immutable GitHub release (#421):
	// not unpinned, and listed so the report says why a ref that looks
	// unpinned passed.
	ActionRefsImmutableRelease []PinnedRef
	// WorkflowLockfilePath is the scanned branch's workflow lockfile
	// (".github/workflows/actions.lock"), empty when it has none.
	WorkflowLockfilePath string
	// ActionRefsWorkflowLockfile lists the step refs ISSUE-701 accepted
	// because that lockfile locks them (#542). Reusable-workflow calls and
	// the steps of another repository's reusable workflow never appear:
	// lockfiles do not cover reusable workflows.
	ActionRefsWorkflowLockfile []PinnedRef
	// ActionRefsNested counts the entries a composite action or a called
	// workflow pulled in (monorepo spec 2026-10-16 section 8), trusted
	// owners included: they are part of the closure the rules read.
	ActionRefsNested int

	// Actions supply-chain (ISSUE-702, ISSUE-703, ISSUE-402). Counted
	// across every `uses:` entry that has API metadata, regardless of
	// the pin-by-SHA trusted-owner exemption — the rules themselves do
	// not exempt. In practice trusted-owner refs have nil metadata
	// (enrichment skips them) and won't add to either count.
	ActionRefsArchived   int
	ActionRefsVulnerable int
	ActionRefsAmbiguous  int
	// ActionRefsAbsentUpstream (ISSUE-707) counts SHA-pinned refs the
	// upstream repo confirmed do not exist. Guarded on isShaPinned so it
	// stays aligned with the impostor-commit rego, which only fires on a
	// 40-char SHA.
	ActionRefsAbsentUpstream int

	// Container images (ISSUE-102 / ISSUE-103).
	ImagesTotal          int
	ImagesPinnedByDigest int
	ImagesUsingForbidden int
	// ImagesExemptUnpinned counts the exemptImages matches without a
	// digest: not pinned, yet not "Not Pinned By Digest" either, since
	// ISSUE-103 does not judge them.
	ImagesExemptUnpinned int
	// ImagesExempted lists the references of the exempt images whose tag
	// is forbidden, the ones the exemption let through ISSUE-102.
	ImagesExempted []string

	// Docker-in-Docker (ISSUE-412 / ISSUE-413).
	JobsTotal              int
	JobsWithDinD           int
	JobsWithInsecureDaemon int

	// Excessive permissions (ISSUE-803). Counts jobs whose effective
	// `permissions:` is the literal `write-all` shortcut (workflow-
	// level grants are propagated per-job by the collector, so the
	// per-job count is the right denominator either way).
	JobsWithWriteAll int

	// Debug trace (ISSUE-203, GitHub side). VariableBindingsTotal is
	// the env-var denominator displayed by the stats block; mirrors
	// the GitLab side's "Variables Checked". DebugTraceFound counts
	// (job, var) pairs where the variable name matches a configured
	// forbidden entry case-insensitively and the value is truthy.
	VariableBindingsTotal int
	DebugTraceFound       int

	// Package managers (10xx, mise): the mise configs and the tool
	// requests they declare, the denominators of the stats block.
	MiseConfigsTotal int
	MiseToolsTotal   int

	// Reusable workflow secrets (ISSUE-302).
	ReusableCalls               int
	ReusableCallsSecretsInherit int

	// Security jobs (ISSUE-410).
	SecurityJobsTotal    int
	SecurityJobsWeakened int

	// Workflow content scanned for template injection (ISSUE-207).
	ScriptLinesTotal int

	// Unverified script execution (ISSUE-411).
	UnverifiedScriptsFound int

	// CacheWriteExempted lists the exempted jobs (exemptWorkflows,
	// exemptJobs) that ISSUE-705 would have flagged: granted cache write on
	// an untrusted trigger, accepted as a risk (ISSUE-705).
	CacheWriteExempted []string

	// Workflows + properties (ISSUE-802, ISSUE-801).
	WorkflowsTotal                int
	WorkflowsWithDangerousTrigger int
	WorkflowsMissingPermissions   int

	// WorkflowFilesInvalid (ISSUE-423) counts the GitHub workflow files
	// this scan fetched but could not parse as a workflow. These files
	// are not among WorkflowsTotal (never parsed into a job).
	WorkflowFilesInvalid int

	// Branch protection (ISSUE-501 / ISSUE-505).
	BranchesTotal     int
	BranchesProtected int
	BranchesMatched   int // matched a configured namePattern
	// BranchesProtectionDetailsUnknown counts in-scope branches whose
	// protection-detail fetch did not yield authoritative data
	// (typically: GitHub /branches/{name}/protection 403/404 because
	// the token lacks Administration:Read). The branch_non_compliant
	// rule (ISSUE-505) abstains on such branches; this counter exists
	// so the renderer can surface a "we couldn't fully evaluate this"
	// caveat instead of a misleading 100% compliant.
	BranchesProtectionDetailsUnknown int
}

// PipelineOriginMetricsSummary is a simplified version of origin metrics for output
type PipelineOriginMetricsSummary struct {
	JobTotal            uint `json:"jobTotal"`
	JobHardcoded        uint `json:"jobHardcoded"`
	OriginTotal         uint `json:"originTotal"`
	OriginComponent     uint `json:"originComponent"`
	OriginLocal         uint `json:"originLocal"`
	OriginProject       uint `json:"originProject"`
	OriginRemote        uint `json:"originRemote"`
	OriginTemplate      uint `json:"originTemplate"`
	OriginGitLabCatalog uint `json:"originGitLabCatalog"`
	OriginOutdated      uint `json:"originOutdated"`
}

// PipelineImageMetricsSummary is a simplified version of image metrics for output
type PipelineImageMetricsSummary struct {
	Total uint `json:"total"`
}

// AnalyzedCIConfig is the CI configuration a run evaluated, emitted in the
// JSON report so a consumer knows exactly which input produced the findings
// (#443). It is provider-shaped: a GitLab run fills Path/Content/Merged (one
// resolved pipeline), a GitHub run fills Workflows (each scanned file).
type AnalyzedCIConfig struct {
	// Path is the GitLab CI config path that was analyzed (the project's
	// ci_config_path, default ".gitlab-ci.yml"). Empty on the GitHub path.
	Path string `json:"path,omitempty"`
	// Content is the GitLab configuration that findings were evaluated
	// against. Merged reports whether it is the include-merged pipeline
	// (true) rather than a single raw file.
	Content string `json:"content,omitempty"`
	Merged  bool   `json:"merged,omitempty"`
	// Workflows are the GitHub workflow files that were scanned, each with
	// its repo-relative path and content. Empty on the GitLab path.
	Workflows []AnalyzedWorkflowFile `json:"workflows,omitempty"`
}

// AnalyzedWorkflowFile is one scanned GitHub workflow file (#443).
type AnalyzedWorkflowFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}
