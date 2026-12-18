package control

import "strings"

// docsBaseURL is the base URL for Plumber issue documentation.
// Each issue code links to its dedicated documentation page.
const docsBaseURL = "https://getplumber.io/docs/cli/issues/"

// ErrorCode represents a unique Plumber issue code (ISSUE-XXX format).
//
// ISSUE codes are immutable identifiers (#458): the platform keys durable
// state (issues, history, dismissals) on them. A code is never renumbered,
// never reused for a different meaning, and survives any rename of titles
// or control names. TestIssueCodesAreUnique pins uniqueness;
// TestEveryRegoIssueCodeIsRegistered pins that no policy emits an
// unregistered code.
type ErrorCode string

// IssueSeverity is the documented severity for an issue code (aligned with getplumber.io issue docs).
type IssueSeverity string

const (
	SeverityCritical IssueSeverity = "critical"
	SeverityHigh     IssueSeverity = "high"
	SeverityMedium   IssueSeverity = "medium"
	SeverityLow      IssueSeverity = "low"
)

// Issue codes for container image controls (1xx)
const (
	// ISSUE-101: Container image comes from an unauthorized registry
	CodeImageUnauthorizedSource ErrorCode = "ISSUE-101"
	// ISSUE-102: Container image uses a forbidden tag (e.g., latest, dev)
	CodeImageForbiddenTag ErrorCode = "ISSUE-102"
	// ISSUE-103: Container image is not pinned by digest
	CodeImageNotPinnedByDigest ErrorCode = "ISSUE-103"
	// ISSUE-701: Third-party GitHub Action reference is not pinned by commit SHA
	CodeActionUnpinned ErrorCode = "ISSUE-701"
	// ISSUE-704: Container registry password is hard-coded in the workflow
	CodeContainerHardcodedCredentials ErrorCode = "ISSUE-704"
	// ISSUE-705: Job granted cache write (cache-mode: write) on an untrusted trigger
	CodeCachePoisoning ErrorCode = "ISSUE-705"
	// ISSUE-717 is RETIRED, do not reuse. It carried the unresolvable
	// conditional-cache variant of the old release cache check, removed
	// with it in issue #533.
	// ISSUE-702: Action is hosted in an archived GitHub repository
	CodeActionArchivedRepo ErrorCode = "ISSUE-702"
	// ISSUE-707: Pinned commit SHA does not exist in the action's upstream repository
	CodeImpostorCommit ErrorCode = "ISSUE-707"
	// ISSUE-708: `# vX.Y.Z` comment does not match the SHA the ref resolves to
	CodeRefVersionMismatch ErrorCode = "ISSUE-708"
	// ISSUE-709: Action pinned by SHA is stale vs the latest upstream release
	CodeStaleActionRef ErrorCode = "ISSUE-709"
	// ISSUE-703: Action version carries a published security advisory
	CodeKnownVulnerableAction ErrorCode = "ISSUE-703"
	// ISSUE-711: Third-party action duplicates a runner built-in (gh CLI, etc.)
	CodeSuperfluousAction ErrorCode = "ISSUE-711"
	// ISSUE-706: Dockerfile FROM reference is not pinned by digest
	CodeDockerfileUnpinnedBase ErrorCode = "ISSUE-706"
	// ISSUE-712: Release / publish workflow produces unsigned artefacts
	CodeReleaseWorkflowUnsigned ErrorCode = "ISSUE-712"
	// ISSUE-713: Third-party GitHub Action comes from an unauthorized source
	CodeActionUnauthorizedSource ErrorCode = "ISSUE-713"
	// ISSUE-714: Action fetches and runs remote code from a mutable ref, in the open (no integrity check)
	CodeActionMutableRemoteExec ErrorCode = "ISSUE-714"
	// ISSUE-715: Action OBFUSCATES a remote code fetch/exec (decode-then-run)
	CodeActionObfuscatedRemoteExec ErrorCode = "ISSUE-715"
	// ISSUE-716: Action source could not be verified (fetch failed): not a pass
	CodeActionRemoteExecUnverified ErrorCode = "ISSUE-716"
	// ISSUE-718: A reference of a workflow the lockfile lists is missing from its entry
	CodeWorkflowLockfileMissingReference ErrorCode = "ISSUE-718"
)

// Issue codes for CI/CD variable controls (2xx)
const (
	// ISSUE-201: CI/CD settings variable is not protected (exposed to pipelines on unprotected branches)
	CodeCicdVariableUnprotected ErrorCode = "ISSUE-201"
	// ISSUE-202: CI/CD settings variable is not masked (its value prints in job logs)
	CodeCicdVariableUnmasked ErrorCode = "ISSUE-202"
	// ISSUE-203: Pipeline enables CI debug trace (CI_DEBUG_TRACE or CI_DEBUG_SERVICES)
	CodeDebugTraceEnabled ErrorCode = "ISSUE-203"
	// ISSUE-204: Unsafe variable expansion in shell re-interpretation context (eval, sh -c, etc.)
	CodeUnsafeVariableExpansion ErrorCode = "ISSUE-204"
	// ISSUE-205: A variable that should only be set in CI/CD Settings is overridden in the pipeline config
	CodeJobVariableOverridden ErrorCode = "ISSUE-205"
	// ISSUE-207: Workflow inlines user-controlled template expressions into a run: script
	CodeTemplateInjection ErrorCode = "ISSUE-207"
	// ISSUE-208: Workflow re-enables deprecated GitHub Actions workflow commands
	CodeInsecureCommands ErrorCode = "ISSUE-208"
	// ISSUE-209: Workflow writes untrusted content to $GITHUB_ENV or $GITHUB_PATH
	CodeGitHubEnvInjection ErrorCode = "ISSUE-209"
	// ISSUE-210: Workflow gates behaviour on a spoofable actor/bot check
	CodeBotConditions ErrorCode = "ISSUE-210"
	// ISSUE-211: Workflow `if:` condition is logically unsound (always true/false, tautology)
	CodeUnsoundCondition ErrorCode = "ISSUE-211"
	// ISSUE-212: Workflow misuses the `contains()` built-in (argument order, type)
	CodeUnsoundContains ErrorCode = "ISSUE-212"
	// ISSUE-215: Workflow expands a `vars.*` template into a shell script
	CodeTemplateInjectionVars ErrorCode = "ISSUE-215"
	// ISSUE-213: Workflow exports the whole `github` context via toJson(github)
	CodeUnsafeGithubContextDump ErrorCode = "ISSUE-213"
	// ISSUE-214: Workflow installs a package without pinning a version / lockfile
	CodeUnpinnedPackageInstall ErrorCode = "ISSUE-214"
)

// Issue codes for secret and credential handling controls (3xx)
const (
	// ISSUE-301 is RETIRED, do not reuse. It carried the gitleaks-based
	// "secret leak in pipeline configuration" rule until the integration
	// was removed (#310, advisory GHSA-w2xj-4v44-6rqr), and the
	// downstream jobs platform has mapped that meaning to 301 since
	// before the CLI rule existed, so the slot must stay vacant forever.

	// ISSUE-302: Reusable workflow called with `secrets: inherit`
	CodeSecretsInherit ErrorCode = "ISSUE-302"
	// ISSUE-303: Secret dereferenced via fromJSON bypasses log redaction
	CodeUnredactedSecrets ErrorCode = "ISSUE-303"
	// ISSUE-801: Workflow grants no explicit permissions, relying on the repo default
	CodeUndocumentedPermissions ErrorCode = "ISSUE-801"
	// ISSUE-305: Secret used without an environment gate
	CodeSecretsOutsideEnv ErrorCode = "ISSUE-305"
	// ISSUE-306: GitHub App token issued with revocation disabled
	CodeGitHubAppSkipRevoke ErrorCode = "ISSUE-306"
	// ISSUE-307: Checkout persists credentials in .git/config, latent
	// hygiene (low). The demonstrable-leak escalation is ISSUE-310.
	CodeArtipacked ErrorCode = "ISSUE-307"
	// ISSUE-308: Workflow reads a secret via a dynamic index (secrets[expr])
	CodeSecretsDynamicIndex ErrorCode = "ISSUE-308"
	// ISSUE-309: Workflow exfiltrates the entire secrets context via toJson(secrets).
	// Moved from ISSUE-301 in the 301/309 swap so the leaked-secrets rule could
	// take the slot already used by the downstream jobs platform.
	CodeOverprovisionedSecrets ErrorCode = "ISSUE-309"
	// ISSUE-310: Persisted checkout credentials are packed into an uploaded
	// artifact (`.git` in the artifact): the demonstrable ArtiPACKED leak.
	CodeArtipackedExfiltrated ErrorCode = "ISSUE-310"
)

// Issue codes for pipeline composition controls (4xx)
const (
	// ISSUE-401: Job is hardcoded (not sourced from include/component)
	CodeJobHardcoded ErrorCode = "ISSUE-401"
	// ISSUE-402: External CI ref collides with both a tag and a branch upstream
	// (GitLab include/component @ref, GitHub action/reusable-workflow @ref)
	CodeRefConfusion ErrorCode = "ISSUE-402"
	// ISSUE-403: Include uses an outdated version
	CodeIncludeOutdated ErrorCode = "ISSUE-403"
	// ISSUE-404: Include uses a forbidden version
	CodeIncludeForbiddenVersion ErrorCode = "ISSUE-404"
	// ISSUE-405: Required template is missing from the pipeline
	CodeTemplateMissing ErrorCode = "ISSUE-405"
	// ISSUE-406: Required template jobs are overridden
	CodeTemplateOverridden ErrorCode = "ISSUE-406"
	// ISSUE-408: Required component is missing from the pipeline
	CodeComponentMissing ErrorCode = "ISSUE-408"
	// ISSUE-409: Required component jobs are overridden
	CodeComponentOverridden ErrorCode = "ISSUE-409"
	// ISSUE-410: Security job is weakened (allow_failure, rules override, when: manual)
	CodeSecurityJobWeakened ErrorCode = "ISSUE-410"
	// ISSUE-411: Pipeline executes unverified scripts (curl|bash, base64|bash, download-then-exec, |sh)
	CodeUnverifiedScriptExecution ErrorCode = "ISSUE-411"
	// ISSUE-412: CI/CD job uses a Docker-in-Docker (dind) service
	CodeDockerInDockerUsage ErrorCode = "ISSUE-412"
	// ISSUE-413: CI/CD job uses Docker-in-Docker with insecure daemon configuration
	CodeDockerInDockerInsecure ErrorCode = "ISSUE-413"
	// ISSUE-414: GitLab CI/CD component comes from an unauthorized source
	CodeComponentUnauthorizedSource ErrorCode = "ISSUE-414"
	// ISSUE-415: GitLab CI/CD function comes from an unauthorized source (deprecated
	// reference forms are counted as a stat, not flagged)
	CodeFunctionUnauthorizedSource ErrorCode = "ISSUE-415"
	// ISSUE-802: Job reaches a dangerous trigger (workflow_run, issue_comment,
	// pull_request_review*, discussion*, gollum, fork) AND checks out fork
	// content. pull_request_target is owned by ISSUE-804.
	CodeDangerousTriggers ErrorCode = "ISSUE-802"
	// ISSUE-804: pull_request_target workflow explicitly checks out the PR head (tj-actions pattern)
	CodePullRequestTargetWithHeadCheckout ErrorCode = "ISSUE-804"
	// ISSUE-417: Required action or reusable workflow is not referenced anywhere in the project's workflows
	CodeRequiredActionMissing ErrorCode = "ISSUE-417"
)

// Issue codes for workflow-hygiene controls (4xx, plus the 9xx repo-hygiene codes)
const (
	// ISSUE-422: Workflow has no explicit `name:` field
	CodeAnonymousDefinition ErrorCode = "ISSUE-422"
	// ISSUE-418: Workflow has no `concurrency:` block at either level
	CodeMissingConcurrency ErrorCode = "ISSUE-418"
	// ISSUE-419: Workflow uses a misfeature pattern (shell: cmd, inline pip install curl|sh, …)
	CodeWorkflowMisfeature ErrorCode = "ISSUE-419"
	// ISSUE-420: Workflow script contains obfuscation (zero-width / non-ASCII unicode, bidi)
	CodeWorkflowObfuscation ErrorCode = "ISSUE-420"
	// ISSUE-421: PyPI / npm publish relies on a static token instead of OIDC trusted publishing
	CodeUseTrustedPublishing ErrorCode = "ISSUE-421"
	// ISSUE-423: A file under .github/workflows cannot be parsed as a workflow
	CodeInvalidWorkflow ErrorCode = "ISSUE-423"
	// ISSUE-901: dependabot.yml re-enables insecure external code execution
	CodeDependabotInsecureExec ErrorCode = "ISSUE-901"
	// ISSUE-902: dependabot.yml update ecosystem has no cooldown window
	CodeDependabotMissingCooldown ErrorCode = "ISSUE-902"
	// ISSUE-903: Repository has workflows but no dependency update tool configured
	CodeDependencyUpdateToolMissing ErrorCode = "ISSUE-903"
	// ISSUE-904: Repository has workflows but none runs a SAST scanner
	CodeSASTWorkflowMissing ErrorCode = "ISSUE-904"
	// ISSUE-905: Repository has workflows but no SECURITY.md policy file
	CodeSecurityPolicyMissing ErrorCode = "ISSUE-905"
)

// Issue codes for access and authorization controls (5xx)
const (
	// ISSUE-501: Branch is not protected
	CodeBranchUnprotected ErrorCode = "ISSUE-501"
	// ISSUE-502: A merge-request approval rule covering all protected branches requires fewer approvals than the configured minimum
	CodeMRApprovalRulesBelowMinimum ErrorCode = "ISSUE-502"
	// ISSUE-503: The project's merge-request approval settings do not meet the configured expectations
	CodeMRApprovalSettingsNonCompliant ErrorCode = "ISSUE-503"
	// ISSUE-504: No merge-request approval rule applies to all protected branches
	CodeMRApprovalRulesAllBranchesMissing ErrorCode = "ISSUE-504"
	// ISSUE-505: Branch has non-compliant protection settings
	CodeBranchNonCompliant ErrorCode = "ISSUE-505"
	// ISSUE-506: The project's merge-request/merge settings do not meet the configured expectations
	CodeMRSettingsNonCompliant ErrorCode = "ISSUE-506"
	// ISSUE-510: A release tag pattern in use is not protected (updates, deletions or creation left open)
	CodeTagUnprotected ErrorCode = "ISSUE-510"
	// ISSUE-507: The project's member count for a role is outside the configured quota
	CodeProjectMemberQuota ErrorCode = "ISSUE-507"
	// ISSUE-511: A job in scope (by default one that reads secrets) asks for a runner that is not authorized
	CodeRunnerUnauthorized ErrorCode = "ISSUE-511"
	// ISSUE-512: A job in scope asks for a runner an expression decides, so whether it is authorized is not known before the job runs
	CodeRunnerUnknowable ErrorCode = "ISSUE-512"
	// ISSUE-803: Job runs with overly broad permissions (write-all)
	CodeExcessivePermissions ErrorCode = "ISSUE-803"
)

// Issue codes for security-policy-source controls (6xx)
const (
	// ISSUE-601: No (or the wrong) GitLab security policy project is linked
	CodeSecurityPolicyProjectNotSet ErrorCode = "ISSUE-601"
)

// Issue codes for the mise-en-place control (10xx). Codes are numbered
// in sequence, whatever check they belong to; Subject groups them
// (lockfile, presence, versions, sources, tasks). The next package
// manager takes 11xx.
const (
	// ISSUE-1001: Tools are declared in a mise config and its lockfile is not committed
	CodeMiseLockfileMissing ErrorCode = "ISSUE-1001"
	// ISSUE-1002: A mise config turns lockfiles off (`[settings] lockfile = false`)
	CodeMiseLockfileDisabled ErrorCode = "ISSUE-1002"
	// ISSUE-1003: A mise tool request has no matching entry in mise.lock
	CodeMiseToolNotLocked ErrorCode = "ISSUE-1003"
	// ISSUE-1004: A download locked in mise.lock has no checksum
	CodeMiseChecksumMissing ErrorCode = "ISSUE-1004"
	// ISSUE-1005: A download locked in mise.lock records a provenance outside trustedProvenance
	CodeMiseProvenanceUntrusted ErrorCode = "ISSUE-1005"
	// ISSUE-1006: A download locked in mise.lock has no provenance where requireProvenance asks for one
	CodeMiseProvenanceMissing ErrorCode = "ISSUE-1006"
	// ISSUE-1007: A platform listed in requiredPlatforms is not locked in mise.lock
	CodeMisePlatformNotLocked ErrorCode = "ISSUE-1007"
	// ISSUE-1008: mise.lock uses a format older than minimumLockfileVersion
	CodeMiseLockfileOutdatedFormat ErrorCode = "ISSUE-1008"
	// ISSUE-1009: A tool is declared in asdf's .tool-versions, which mise never locks
	CodeMiseToolVersionsUnlocked ErrorCode = "ISSUE-1009"
	// ISSUE-1010: mise is required and the repository has no mise config
	CodeMiseMissing ErrorCode = "ISSUE-1010"
	// ISSUE-1011: A mise tool request uses a forbidden version (latest, lts, nightly, ...)
	CodeMiseVersionForbidden ErrorCode = "ISSUE-1011"
	// ISSUE-1012: A mise tool request cannot be read statically (template, empty or unquoted version)
	CodeMiseVersionUnreadable ErrorCode = "ISSUE-1012"
	// ISSUE-1013: A mise tool is not in trustedTools
	CodeMiseToolUntrusted ErrorCode = "ISSUE-1013"
	// ISSUE-1014: A download URL locked in mise.lock is not in trustedRegistries
	CodeMiseRegistryUntrusted ErrorCode = "ISSUE-1014"
	// ISSUE-1015: A mise url_replacements entry sends downloads to a URL outside trustedReplacement
	CodeMiseReplacementUntrusted ErrorCode = "ISSUE-1015"
	// ISSUE-1016: A mise tool option sets a download URL outside trustedOptions
	CodeMiseOptionUntrusted ErrorCode = "ISSUE-1016"
	// ISSUE-1017: A mise project does not declare every task of tasks.required
	CodeMiseTasksMissing ErrorCode = "ISSUE-1017"
	// ISSUE-1018: A tool is locked in mise.lock without a download URL or checksum
	CodeMiseDownloadNotLocked ErrorCode = "ISSUE-1018"
	// ISSUE-1019: A mise local config (mise.local.toml, ...) is committed
	CodeMiseLocalConfigCommitted ErrorCode = "ISSUE-1019"
)

// Subjects of the mise-en-place codes (ErrorCodeInfo.Subject).
const (
	SubjectMiseLockfile = "lockfile"
	SubjectMisePresence = "presence"
	SubjectMiseVersions = "versions"
	SubjectMiseSources  = "sources"
	SubjectMiseTasks    = "tasks"
)

// ErrorCodeInfo provides metadata about an issue code.
type ErrorCodeInfo struct {
	// Code is the unique issue code (e.g., ISSUE-102).
	Code ErrorCode `json:"code"`
	// Severity reflects potential impact (see documentation); used for Plumber Score.
	Severity IssueSeverity `json:"severity"`
	// Title is a short human-readable title used by SARIF / GLSAST / JSON
	// renderers when no provider-specific override is set. Acts as the
	// default; the catalog DisplayName covers the terminal renderer's
	// per-provider naming separately.
	Title string `json:"title"`
	// Description explains what the issue is. Same fallback semantics as
	// Title: rendered as-is when no provider override is set.
	Description string `json:"description"`
	// Remediation provides guidance on how to fix the issue.
	Remediation string `json:"remediation"`
	// NestedRemediation replaces Remediation on a finding whose reference a
	// composite action or a called workflow pulled in (its data carries via,
	// spec 2026-10-16 section 6): the user cannot edit the container, so the
	// fix is on the outermost action. Empty when the remediation applies
	// either way.
	NestedRemediation string `json:"nestedRemediation,omitempty"`
	// DocURL is a direct link to the documentation for this issue.
	DocURL string `json:"docUrl"`
	// ControlName is the .plumber.yaml control key this code belongs to.
	ControlName string `json:"controlName"`
	// Subject groups the codes of one control by the check that raises
	// them, so they can be filtered together (mise-en-place: lockfile,
	// presence, versions, sources, tasks). Empty for other controls.
	Subject string `json:"subject,omitempty"`
	// Role decides how a finding of this code enters the score (spec: contextual
	// score). EntryKind is set for RoleEntry only and names the situation fact
	// the finding anchors to.
	Role      CodeRole  `json:"role"`
	EntryKind EntryKind `json:"entryKind,omitempty"`

	// TitleByProvider lets cross-provider controls render different titles
	// in SARIF / JSON / GLSAST depending on which provider produced the
	// finding (mirrors the per-provider DisplayName already supported by
	// the catalog). Keyed by "gitlab" / "github". An empty map (the common
	// case) means TitleFor() falls back to Title for every provider.
	TitleByProvider map[string]string `json:"titleByProvider,omitempty"`
	// DescriptionByProvider works the same way for the longer description.
	DescriptionByProvider map[string]string `json:"descriptionByProvider,omitempty"`
}

// TitleFor returns the title to render for a finding emitted under the
// given provider ("gitlab" / "github"). Falls back to Title if no
// override is registered for the provider, so codes that don't need
// per-provider divergence stay a single Title declaration.
func (i ErrorCodeInfo) TitleFor(provider string) string {
	if override, ok := i.TitleByProvider[provider]; ok && override != "" {
		return override
	}
	return i.Title
}

// DescriptionFor mirrors TitleFor for the description.
func (i ErrorCodeInfo) DescriptionFor(provider string) string {
	if override, ok := i.DescriptionByProvider[provider]; ok && override != "" {
		return override
	}
	return i.Description
}

// errorCodeRegistry maps issue codes to their metadata.
var errorCodeRegistry = map[ErrorCode]ErrorCodeInfo{
	// Container image controls (1xx)
	CodeImageUnauthorizedSource: {
		Code:        CodeImageUnauthorizedSource,
		Severity:    SeverityHigh,
		Title:       "Untrusted image source",
		Description: "A container image is pulled from a registry that is not listed in the authorized sources. Using untrusted registries increases supply chain attack risk.",
		Remediation: "Use images from an authorized registry configured in .plumber.yaml under containerImageMustComeFromAuthorizedSources.trustedUrls, or add the registry to the authorized list.",
		DocURL:      docsBaseURL + string(CodeImageUnauthorizedSource),
		ControlName: "containerImageMustComeFromAuthorizedSources",
		// Role: hygiene, not entry: a registry outside the authorized list is a trust policy finding; ISSUE-102 and ISSUE-103 anchor the path when the reference can change.
		Role: RoleHygiene,
	},
	CodeImageForbiddenTag: {
		Code:        CodeImageForbiddenTag,
		Severity:    SeverityMedium,
		Title:       "Forbidden container image tag",
		Description: "A container image in the pipeline uses a tag that is forbidden by the configuration (e.g., 'latest', 'dev'). Mutable tags make builds non-reproducible because the underlying image can change without notice.",
		Remediation: "Pin the image to a specific immutable version tag (e.g., 'python:3.12.1' instead of 'python:latest'). Configure forbidden tags in .plumber.yaml under containerImageMustNotUseForbiddenTags.tags.",
		DocURL:      docsBaseURL + string(CodeImageForbiddenTag),
		ControlName: "containerImageMustNotUseForbiddenTags",
		Role:        RoleEntry,
		EntryKind:   EntryMutableDependency,
	},
	CodeImageNotPinnedByDigest: {
		Code:        CodeImageNotPinnedByDigest,
		Severity:    SeverityHigh,
		Title:       "Container image is not pinned by digest",
		Description: "A container image in the pipeline is not pinned by its SHA256 digest. Without digest pinning, a tag can be reassigned to a different image, introducing supply chain risks.",
		Remediation: "Pin the image using its digest: 'image: registry.example.com/myimage@sha256:abc123...'. You can find the digest with 'docker inspect --format={{.RepoDigests}} <image>'.",
		DocURL:      docsBaseURL + string(CodeImageNotPinnedByDigest),
		ControlName: "containerImageMustNotUseForbiddenTags",
		Role:        RoleEntry,
		EntryKind:   EntryMutableDependency,
	},
	CodeActionUnpinned: {
		Code:              CodeActionUnpinned,
		Severity:          SeverityHigh,
		Title:             "Third-party action reference is not pinned by commit SHA",
		Description:       "A GitHub Actions workflow references a third-party action with a mutable ref (tag or branch) instead of a 40-character commit SHA. Tag and branch refs can be reassigned by the action's maintainer, or by an attacker who compromises the action's repository, to point at arbitrary code, which then runs inside the caller workflow with its secrets. The March 2025 tj-actions/changed-files compromise (CVE-2025-30066) propagated this way to hundreds of repositories, including aquasecurity/trivy. A tag backed by an immutable GitHub release (`immutable: true` on the release of that exact tag) can never be moved or deleted, so it is accepted as pinned and listed with `pinnedVia: immutable_release`; a floating major tag such as `@v4` has no release behind it and is still reported. The exemption needs a GitHub token: when the release cannot be read, the reference is reported. When the analyzed branch commits a workflow dependency lockfile (`.github/workflows/actions.lock`), the runner executes the commits it records for the steps of the workflows it lists under `workflows:`, so a step whose workflow lists its reference, with a dependency entry, is accepted and listed with `pinnedVia: workflow_lockfile`. GitHub applies the lockfile per workflow file: a workflow it does not list runs its actions at their live refs, and its steps are reported with a message that says so. Reusable workflows are not in the lockfile schema: a reusable-workflow call is still reported when its ref is mutable, and so are the steps of a reusable workflow defined in another repository (that repository's own lockfile is not read). A caller's run fails to start when a called reusable workflow has no lockfile of its own, but that requirement does not pin the call. A lockfile Plumber cannot read (not YAML, an unknown `version`) locks no step, with a warning.",
		Remediation:       "Replace `uses: owner/action@v4` with `uses: owner/action@<40-char-sha>` and add a `# vX.Y.Z` comment to document the version, or reference the exact tag of an immutable release (`uses: owner/action@v4.2.1`) when the action publishes immutable releases. Tools like Dependabot's `version-update-strategy: sha-and-version` can automate the update flow. For step references, a workflow lockfile is an alternative (`gh extension install github/gh-actions-lock && gh actions-lock`); lockfiles are not available on GitHub Enterprise Server, and workflows using local-path actions cannot be onboarded yet. Reusable workflow calls still need a commit SHA, lockfile or not. Official GitHub-owned actions (actions/*, github/*) can be excluded if they are in the workflow's trusted boundary.",
		NestedRemediation: "Pin the outermost action to a commit SHA whose definition pins this reference, or vendor the chain into `./.github/actions/` and pin it there. The reference sits in a container you do not edit (the finding names it), so asking its maintainer to pin it is the lasting fix.",
		DocURL:            docsBaseURL + string(CodeActionUnpinned),
		ControlName:       "actionsMustBePinnedByCommitSha",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeCachePoisoning: {
		Code:        CodeCachePoisoning,
		Severity:    SeverityHigh,
		Title:       "Untrusted trigger granted cache write",
		Description: "A job runs on an event GitHub restricts to read-only cache access (pull_request_target, issue_comment, workflow_run and every other event that runs on the default branch, apart from push, workflow_dispatch, repository_dispatch, delete, registry_package, page_build and schedule), and its `cache-mode:` (on the job or its workflow) is `write` or `write-only`. GitHub isolates caches by ref, and a run restores caches from its own ref and from the default branch. The explicit grant lifts GitHub's read-only default, so code running in that job (a comment body, a pull request's head, an upstream run's artifact) can create or overwrite caches that every default-branch run restores, including release and publish jobs.",
		Remediation: "Set `cache-mode: read` on the job (or the workflow) for these events, and keep the cache maintained by a trusted workflow, for example one triggered by `push` on the default branch. If the job must write the cache and runs no untrusted code, list it under `exemptJobs` or its workflow under `exemptWorkflows` to accept the risk.",
		DocURL:      docsBaseURL + string(CodeCachePoisoning),
		ControlName: "untrustedTriggersMustNotWriteCache",
		// Role: entry: the cache a job running on an untrusted trigger can write is how its content gets into the jobs restoring it.
		Role:      RoleEntry,
		EntryKind: EntryPoisonedCache,
	},
	CodeActionArchivedRepo: {
		Code:              CodeActionArchivedRepo,
		Severity:          SeverityHigh,
		Title:             "Action is hosted in an archived repository",
		Description:       "A GitHub Actions workflow references an action whose upstream repository is archived. Archived repos no longer receive maintenance (security fixes, dependency bumps, compatibility patches all stop), and any existing vulnerability stays open forever. A new SHA can still be pushed by the last maintainer, so even pinning by SHA does not make the reference safe against a future takeover.",
		Remediation:       "Replace the action with a maintained fork (audit the fork's owner first) or with an equivalent step implemented inline. If the behaviour is trivial, inlining the shell logic avoids the supply-chain dependency entirely.",
		NestedRemediation: "Replace the outermost action, or vendor the chain into `./.github/actions/` and drop the archived action there. The archived repository is pulled in by a container you do not edit (the finding names it), so ask its maintainer to move off it.",
		DocURL:            docsBaseURL + string(CodeActionArchivedRepo),
		ControlName:       "actionsMustNotBeArchived",
		// Role: hygiene, not entry: an archived repository is frozen, not mutable; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeActionUnauthorizedSource: {
		Code:              CodeActionUnauthorizedSource,
		Severity:          SeverityHigh,
		Title:             "Action comes from an unauthorized source",
		Description:       "A GitHub Actions workflow references an action whose source is not authorized. Every third-party action runs with the caller workflow's token and secrets, so an unvetted owner is a direct supply-chain entry point: the vector behind the tj-actions/changed-files compromise (CVE-2025-30066), where an attacker also exploited repository rename/re-creation to squat a once-trusted name. Restricting actions to GitHub-official owners, an explicit org allowlist, and a minimum-popularity floor shrinks that attack surface to vetted sources.",
		Remediation:       "Use an action from an authorized source. Configure the allowlist in .plumber.yaml under githubActionMustComeFromAuthorizedSources: keep trustGithubOfficialActions on for actions/* and github/*, add trusted owners or actions to trustedGithubActions (exact `owner/repo` or `owner/*`), and optionally set minimumStars to require a popularity threshold. Vendoring the action into a local `./.github/actions/\u2026` directory removes the external dependency entirely.",
		NestedRemediation: "Replace the outermost action with one whose chain only pulls authorized sources, or vendor the chain into `./.github/actions/` and replace the reference there. The reference sits in a container you do not edit (the finding names it), so ask its maintainer to depend on authorized sources.",
		DocURL:            docsBaseURL + string(CodeActionUnauthorizedSource),
		ControlName:       "githubActionMustComeFromAuthorizedSources",
		// Role: hygiene, not entry: an owner outside the authorized list is a trust policy finding; ISSUE-701 and its siblings anchor the path when the reference can change.
		Role: RoleHygiene,
	},
	CodeActionMutableRemoteExec: {
		Code:              CodeActionMutableRemoteExec,
		Severity:          SeverityHigh,
		Title:             "Action fetches and runs remote code from a mutable ref (in the open)",
		Description:       "A third-party action's own source fetches and executes a script from a MOVING ref (a branch such as main/master, not a tag or SHA) of another repository at runtime, and does not verify the download against a checksum. Pinning the action by commit SHA does not reach this: the fetched code can change with nothing committed where the pin can see it, so a compromise or retag of that upstream branch runs arbitrary code in the job with its token and secrets. The canonical example is anchore/scan-action, which fetches `raw.githubusercontent.com/anchore/grype/main/install.sh` and runs it. This is a static, text-level match on the action's source: it catches the in-the-open shape, not an author who deliberately hides the fetch (see ISSUE-715), so a clean result asserts 'no known pattern seen', not 'safe'.",
		Remediation:       "Prefer an action that pins its downloads to an immutable ref AND verifies a checksum. Otherwise install the tool yourself from a pinned release, verify it against a checksum committed to your repo, and run it directly; or vendor the action and pin its internal fetch. A fetch that already verifies a pinned checksum is content-pinned and is not flagged here.",
		NestedRemediation: "Replace the outermost action, or vendor the chain into `./.github/actions/` and replace the step that fetches mutable code. A SHA pin on the outermost action does not reach this code and the container that runs it is one you do not edit (the finding names it), so ask its maintainer to pin and verify the download.",
		DocURL:            docsBaseURL + string(CodeActionMutableRemoteExec),
		ControlName:       "actionsMustNotExecuteMutableRemoteCode",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeActionObfuscatedRemoteExec: {
		Code:              CodeActionObfuscatedRemoteExec,
		Severity:          SeverityCritical,
		Title:             "Action obfuscates a remote code fetch/exec",
		Description:       "The action's own source decodes and then executes code: `base64 -d | sh`, `eval \"$(\u2026 | base64 -d)\"`, `eval(atob(\u2026))`, `new Function(atob(x))`, a hex/xxd decode piped to a shell, and similar. No legitimate action needs to hide what it runs at runtime, so obfuscation-then-execute is treated as the strongest signal regardless of the host, ref, or encoding used. This deliberately does NOT chase every possible encoding (an unbounded space); it flags the act of hiding itself, which is what makes a clean result meaningful here.",
		Remediation:       "Remove the obfuscation. If the action is a dependency, drop or vendor it and replace the hidden fetch with an explicit, pinned, checksum-verified install. An action that must decode data at runtime should not feed that decoded value into a shell or eval.",
		NestedRemediation: "Stop using the outermost action until the obfuscated fetch in its chain is explained, or vendor the chain into `./.github/actions/` without that step. The container that hides it is one you do not edit (the finding names it), so report it to its maintainer.",
		DocURL:            docsBaseURL + string(CodeActionObfuscatedRemoteExec),
		ControlName:       "actionsMustNotExecuteMutableRemoteCode",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeActionRemoteExecUnverified: {
		Code:              CodeActionRemoteExecUnverified,
		Severity:          SeverityLow,
		Title:             "Action source could not be verified",
		Description:       "Plumber could not fetch the action's own source (a network error, API rate limit, GitHub Enterprise Server host, private repo, or a Docker-image action) so it could not confirm whether the action fetches mutable remote code at runtime. This is surfaced as an explicit could-not-verify finding rather than a silent pass, because a silent pass would let the same repository score differently across CI environments and would over-claim safety on an unchecked dependency.",
		Remediation:       "Re-run where the action source is reachable (authenticated token, network access) to get a definitive result, or vendor the action so its source is local and auditable. This finding is informational: it flags an unchecked dependency, not a confirmed problem.",
		NestedRemediation: "Give the run read access to the container's source (a token that can read it), or vendor the chain into `./.github/actions/` so it can be scanned. The container is one you do not edit (the finding names it).",
		DocURL:            docsBaseURL + string(CodeActionRemoteExecUnverified),
		ControlName:       "actionsMustNotExecuteMutableRemoteCode",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeWorkflowLockfileMissingReference: {
		Code:        CodeWorkflowLockfileMissingReference,
		Severity:    SeverityMedium,
		Title:       "Workflow lockfile misses a reference",
		Description: "The workflow lockfile (`.github/workflows/actions.lock`) lists the workflow under `workflows:`, and the runner then requires every remote action the workflow uses to be listed in that entry. A `uses:` written in the workflow that the entry does not list stops the whole run at startup (`Invalid lockfile: The lockfile is missing ...`), whether or not `dependencies:` has an entry for it. A remote action inside a `./` or `$/` composite action of the repository is checked when the step runs: one the entry does not list fails that step (`lockfile missing pin for ...`) after the earlier steps ran. `gh actions-lock` cannot list what a `./` composite uses, so a `./` composite fails in a listed workflow unless every remote action it calls is also one the workflow uses directly. An entry written `[]` gives the job no lockfile at runtime, so only the workflow's own steps are checked there. The reference never runs unlocked: the run or the step fails, and the usual way out, dropping the workflow from the lockfile, runs every action of it at its live ref.",
		Remediation: "Run `gh actions-lock` to add the reference to the workflow's entry. For a `./` composite the workflow calls, run `gh actions-lock --migrate-local-actions`, which rewrites `uses: ./…` to the self-repository form `uses: $/…` that the lockfile can cover, then locks what it uses. The flag does not touch a composite's `action.yml`: change a `./` written there to `$/` by hand.",
		DocURL:      docsBaseURL + string(CodeWorkflowLockfileMissingReference),
		ControlName: "workflowLockfileMustListReferences",
		Role:        RoleHygiene,
	},
	CodeImpostorCommit: {
		Code:              CodeImpostorCommit,
		Severity:          SeverityCritical,
		Title:             "Pinned commit SHA does not belong to the action's repository",
		Description:       "A workflow pins an action to a commit SHA that does not resolve in the action's upstream repository. That means either the SHA was mistyped (the reference silently runs whatever tag/branch GitHub falls back to, typically the default branch) or, far worse, the author was tricked by a PR comment / stargazer dashboard showing a detached commit that was never merged upstream. The name-and-SHA combination is the precise form of the `impostor commit` attack documented in academic supply-chain literature.",
		Remediation:       "Replace the reference with a SHA that actually belongs to the action's repository. Use `gh api repos/<owner>/<repo>/commits/<sha>` to verify before committing the change. That endpoint only accepts commit SHAs, so a pin naming an annotated tag object answers 422 there; check it with `gh api repos/<owner>/<repo>/git/tags/<sha>` instead, which also reports the tag name and the commit it points at.",
		NestedRemediation: "Pin the outermost action to a version whose chain only pins commits that exist upstream, or vendor the chain into `./.github/actions/` with a pin that exists. The bad pin sits in a container you do not edit (the finding names it), so report it to its maintainer.",
		DocURL:            docsBaseURL + string(CodeImpostorCommit),
		ControlName:       "actionRefsMustExistUpstream",
		// Role: entry, not hygiene: the pinned SHA does not resolve in the action's upstream repository, so the pin vets no upstream code.
		Role:      RoleEntry,
		EntryKind: EntryMutableDependency,
	},
	CodeRefVersionMismatch: {
		Code:        CodeRefVersionMismatch,
		Severity:    SeverityMedium,
		Title:       "`# vX.Y.Z` comment does not match the SHA",
		Description: "A workflow pins an action by commit SHA and adds a trailing `# vX.Y.Z` comment to document the intended version, but the SHA does not correspond to the tag named in the comment. Reviewers scanning diffs trust that annotation and miss the discrepancy, so silent downgrades (or upgrades that claim to be a patch) slip through review unnoticed.",
		Remediation: "Either update the SHA to the one the tag points at, or update the comment to the tag that actually corresponds to the SHA. `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` returns the SHA the tag resolves to.",
		DocURL:      docsBaseURL + string(CodeRefVersionMismatch),
		ControlName: "actionPinCommentsMustMatchSha",
		// Role: hygiene, not entry: the SHA is immutable, the mismatch misleads review, and no situation fact anchors it.
		Role: RoleHygiene,
	},
	CodeStaleActionRef: {
		Code:              CodeStaleActionRef,
		Severity:          SeverityLow,
		Title:             "Action pin is behind the latest upstream release",
		Description:       "A workflow pins an action to a commit SHA that predates the repository's most recent release. The SHA may still work today, but it is missing security fixes, dependency updates, and runtime compatibility changes shipped in later releases. Dependabot's `version-update-strategy: sha-and-version` handles the upgrade loop once configured.",
		Remediation:       "Update the pin to the SHA of the latest release, and refresh the trailing `# vX.Y.Z` comment. Enable Dependabot with `package-ecosystem: github-actions` and `version-update-strategy: sha-and-version` to keep the pins fresh automatically.",
		NestedRemediation: "Move the outermost action to a release whose chain pins a current version, or vendor the chain into `./.github/actions/` and refresh the pin there. The stale pin sits in a container you do not edit (the finding names it), so ask its maintainer to refresh it.",
		DocURL:            docsBaseURL + string(CodeStaleActionRef),
		ControlName:       "actionPinsMustNotBeStale",
		Role:              RoleHygiene,
	},
	CodeKnownVulnerableAction: {
		Code:              CodeKnownVulnerableAction,
		Severity:          SeverityCritical,
		Title:             "Action version carries a published security advisory",
		Description:       "The pinned version of this action appears in the GitHub Advisory Database under the `actions` ecosystem. Running a workflow on a known-vulnerable action version inherits the published vulnerability class (RCE, secret exfiltration, privilege escalation, depending on the advisory). Examples from history: tj-actions/changed-files (CVE-2025-30066), reviewdog/action-setup with the March 2025 compromise, unpatched releases of `actions/artifact`. This check reports every advisory whose affected-version range covers the pinned ref.",
		Remediation:       "Upgrade the action to a version outside the advisory's affected range (the advisory page lists a fixed-in version). Pin by SHA once upgraded so future retags cannot silently revert the fix. Configure Dependabot with `package-ecosystem: github-actions` to receive PR alerts when new advisories land.",
		NestedRemediation: "Move the outermost action to a release whose chain pulls a patched version, or vendor the chain into `./.github/actions/` and upgrade the vulnerable action there. The vulnerable reference sits in a container you do not edit (the finding names it), so ask its maintainer to upgrade it.",
		DocURL:            docsBaseURL + string(CodeKnownVulnerableAction),
		ControlName:       "actionsMustNotCarryKnownCVEs",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeDockerfileUnpinnedBase: {
		Code:        CodeDockerfileUnpinnedBase,
		Severity:    SeverityMedium,
		Title:       "Dockerfile FROM reference is not pinned by digest",
		Description: "A Dockerfile at the root of the repository (or under a known build directory) uses `FROM image:tag` without a `@sha256:…` digest. Tags are mutable at the registry level: an attacker who compromises the registry (or the image maintainer) can re-push the same tag to point at a different layer, silently injecting code into every later build that pulls the reference. The supply chain of the downstream artefact then inherits that substitution. Pinning by digest is the single control that neutralises this vector.",
		Remediation: "Replace `FROM image:tag` with `FROM image:tag@sha256:…`. `docker inspect --format='{{index .RepoDigests 0}}' image:tag` prints the digest for the tag you just pulled. Automate refresh with Dependabot or Renovate (`package-ecosystem: docker`, `version-update-strategy: sha-and-version`) so the pin stays current.",
		DocURL:      docsBaseURL + string(CodeDockerfileUnpinnedBase),
		ControlName: "dockerfilesMustPinBaseImageByDigest",
		// Role: hygiene, not entry: the base image feeds the built artefact, not a pipeline job; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeReleaseWorkflowUnsigned: {
		Code:        CodeReleaseWorkflowUnsigned,
		Severity:    SeverityMedium,
		Title:       "Release / publish workflow produces unsigned artefacts",
		Description: "A workflow runs a release or publish action (goreleaser, softprops/action-gh-release, pypa publish, npm-publish, docker build+push) without invoking any signing step. Consumers pulling the released artefact have no cryptographic handle to verify the artefact was built by the expected pipeline rather than tampered with along the way (cache poisoning, compromised runner, repository takeover). Signing (Sigstore cosign, GPG, SLSA provenance) turns 'I trust this came from that repo' into a falsifiable statement.",
		Remediation: "Add a signing step to the release job: `sigstore/cosign-installer` followed by `cosign sign <artefact>` for container images, `sigstore/gh-action-sigstore-python` for Python wheels, `crazy-max/ghaction-import-gpg` + `gpg --detach-sign` for tarballs, or `--snapshot-github-actions` on goreleaser with the signing pipeline configured. Publish the `.sig` / `.asc` alongside the artefact in the release assets.",
		DocURL:      docsBaseURL + string(CodeReleaseWorkflowUnsigned),
		ControlName: "releaseWorkflowsMustSignArtefacts",
		Role:        RoleHygiene,
	},
	CodeSuperfluousAction: {
		Code:        CodeSuperfluousAction,
		Severity:    SeverityLow,
		Title:       "Third-party action duplicates functionality already on the runner",
		Description: "A workflow uses a third-party action to do something the GitHub-hosted runner already provides out of the box: `gh` CLI operations wrapped by `peter-evans/create-pull-request`, basic cache operations that `actions/cache` already covers, `nick-invision/retry` for a one-line `bash` retry loop. Each extra action is an extra supply-chain dependency for zero capability gain: the sort of reference where an `impostor-commit`, a tag retag, or a compromise of the upstream account buys the attacker a foothold with no functional reason to have taken that risk.",
		Remediation: "Replace the action with the equivalent inline shell step using the runner's built-in tooling (`gh pr create`, `gh release`, simple `bash` retry loops). Keeps the workflow readable AND removes a supply-chain link. When the capability is non-trivial (artifact caching, matrix fan-out), prefer the official `actions/*` action over a third-party duplicate.",
		DocURL:      docsBaseURL + string(CodeSuperfluousAction),
		ControlName: "actionsMustNotDuplicateRunnerBuiltins",
		Role:        RoleHygiene,
	},
	CodeContainerHardcodedCredentials: {
		Code:        CodeContainerHardcodedCredentials,
		Severity:    SeverityCritical,
		Title:       "Container registry password is hard-coded in the workflow",
		Description: "A GitHub Actions workflow sets `jobs.<name>.container.credentials.password` to a literal string instead of a `${{ secrets.X }}` reference. The password is committed to the repository's history in plain text; anyone with read access (including the entire public on a public repo) can retrieve it, and rotating it requires rewriting history to purge the leak.",
		Remediation: "Store the password in a repository, environment, or organization secret and reference it via `${{ secrets.<NAME> }}`. If the password is already exposed in git history, rotate it immediately and purge the literal with `git filter-repo` or a BFG run before re-publishing.",
		DocURL:      docsBaseURL + string(CodeContainerHardcodedCredentials),
		ControlName: "containerCredentialsMustComeFromSecrets",
		// Role: gate. The password sits in the repository's history, readable
		// by anyone with read access, whether or not a path reaches the job.
		Role: RoleGate,
	},

	// CI/CD variable controls (2xx)
	CodeCicdVariableUnprotected: {
		Code:        CodeCicdVariableUnprotected,
		Severity:    SeverityMedium,
		Title:       "CI/CD settings variable is not protected",
		Description: "A project CI/CD settings variable is not marked protected, so it is injected into pipelines running on unprotected branches. Anyone who can push to such a branch can exfiltrate its value.",
		Remediation: "Mark the variable protected in Settings > CI/CD > Variables so it is only exposed to pipelines on protected branches and tags.",
		DocURL:      docsBaseURL + string(CodeCicdVariableUnprotected),
		ControlName: "cicdVariablesMustBeProtected",
		Role:        RolePrivilege,
	},
	CodeCicdVariableUnmasked: {
		Code:        CodeCicdVariableUnmasked,
		Severity:    SeverityMedium,
		Title:       "CI/CD settings variable is not masked",
		Description: "A project CI/CD settings variable is not masked, so its value prints verbatim in every job log a project member can read.",
		Remediation: "Enable masking in Settings > CI/CD > Variables. GitLab requires a value of at least 8 characters; restructure the secret if it cannot be masked by length.",
		DocURL:      docsBaseURL + string(CodeCicdVariableUnmasked),
		ControlName: "cicdVariablesMustBeMasked",
		Role:        RolePrivilege,
	},
	CodeDebugTraceEnabled: {
		Code:        CodeDebugTraceEnabled,
		Severity:    SeverityCritical,
		Title:       "Pipeline enables CI debug trace",
		Description: "The pipeline has CI_DEBUG_TRACE or CI_DEBUG_SERVICES enabled, which exposes all secret variables in the job log output. This is a critical security risk in production pipelines.",
		Remediation: "Remove or set CI_DEBUG_TRACE and CI_DEBUG_SERVICES to 'false' in your .gitlab-ci.yml variables section. These should only be used temporarily for debugging and never committed.",
		DocURL:      docsBaseURL + string(CodeDebugTraceEnabled),
		ControlName: "pipelineMustNotEnableDebugTrace",
		Role:        RolePrivilege,
	},
	CodeUnsafeVariableExpansion: {
		Code:        CodeUnsafeVariableExpansion,
		Severity:    SeverityMedium,
		Title:       "Unsafe variable expansion",
		Description: "A dangerous CI variable is expanded in a shell re-interpretation context (eval, sh -c, bash -c, source, etc.). The expanded value is executed as code, enabling command injection if the variable is user-controlled.",
		Remediation: "Avoid passing variables to commands that re-interpret input as shell code. Use the variable in a safe context (e.g. echo, env) or sanitize/allowlist values. Configure dangerousVariables and allowedPatterns in .plumber.yaml under pipelineMustNotUseUnsafeVariableExpansion.",
		DocURL:      docsBaseURL + string(CodeUnsafeVariableExpansion),
		ControlName: "pipelineMustNotUseUnsafeVariableExpansion",
		Role:        RoleEntry,
		EntryKind:   EntryUntrustedExpression,
	},
	CodeJobVariableOverridden: {
		Code:        CodeJobVariableOverridden,
		Severity:    SeverityHigh,
		Title:       "Job variable overrides controlled variable",
		Description: "A CI/CD variable that should only be set in GitLab CI/CD Settings (as a protected or project-level variable) is redefined in the pipeline configuration. This can neutralize security scanners, disable protections, or alter intended behavior.",
		Remediation: "Remove the variable from .gitlab-ci.yml and set it in GitLab CI/CD Settings > Variables instead. Configure the list of controlled variables in .plumber.yaml under pipelineMustNotOverrideJobVariables.variables.",
		DocURL:      docsBaseURL + string(CodeJobVariableOverridden),
		ControlName: "pipelineMustNotOverrideJobVariables",
		Role:        RoleGate,
	},

	// Pipeline composition controls (4xx)
	CodeJobHardcoded: {
		Code:        CodeJobHardcoded,
		Severity:    SeverityMedium,
		Title:       "Hardcoded job",
		Description: "A job in the pipeline is defined directly in the CI configuration instead of being sourced from a CI/CD component or include. Hardcoded jobs bypass governance and standardization.",
		Remediation: "Replace the hardcoded job with a CI/CD component or an include from an approved catalog. Use 'include:' or 'component:' directives in your .gitlab-ci.yml.",
		DocURL:      docsBaseURL + string(CodeJobHardcoded),
		ControlName: "pipelineMustNotIncludeHardcodedJobs",
		Role:        RoleHygiene,
	},
	CodeRefConfusion: {
		Code:              CodeRefConfusion,
		Severity:          SeverityMedium,
		Title:             "Reference collides with both a tag and a branch",
		Description:       "An external CI reference is pinned to a name that exists upstream **as both a tag and a branch** (classic case: a tag `v1` kept in parallel with a branch `v1`). This covers GitHub Actions `uses:` refs and GitLab `include:` project `ref:` / component `@version` refs. The platform resolves the tag first, so today the pinned, tagged revision runs, but a maintainer rename, a typo, or a parameter that drops a character can switch the binding to the branch, which tracks every push. The ambiguity makes the reference fundamentally unreliable: the reviewer cannot tell from the YAML alone which of the two upstream revisions will execute, and the referenced code runs in the pipeline with its secrets and tokens.",
		Remediation:       "Pin the reference to a 40-character commit SHA (preferred), which is unambiguous. Alternatively, ask the upstream maintainer to remove one of the two colliding refs; keeping both is a supply-chain landmine for every caller.",
		NestedRemediation: "Pin the outermost action to a commit SHA whose chain pins this reference by SHA, or vendor the chain into `./.github/actions/` and pin it there. The ambiguous ref sits in a container you do not edit (the finding names it), so ask its maintainer to pin it.",
		DocURL:            docsBaseURL + string(CodeRefConfusion),
		ControlName:       "externalRefsMustNotCollide",
		Role:              RoleEntry,
		EntryKind:         EntryMutableDependency,
	},
	CodeIncludeOutdated: {
		Code:        CodeIncludeOutdated,
		Severity:    SeverityLow,
		Title:       "Outdated template",
		Description: "An included CI/CD component or template is not using the latest available version. Outdated versions may miss security patches, bug fixes, or improvements.",
		Remediation: "Update the include to use the latest version. Check the component/template repository for the latest release and update the version reference in your .gitlab-ci.yml.",
		DocURL:      docsBaseURL + string(CodeIncludeOutdated),
		ControlName: "includesMustBeUpToDate",
		Role:        RoleHygiene,
	},
	CodeIncludeForbiddenVersion: {
		Code:        CodeIncludeForbiddenVersion,
		Severity:    SeverityMedium,
		Title:       "Forbidden include version",
		Description: "An included CI/CD component or template uses a version that is explicitly forbidden (e.g., a mutable branch reference like 'main' instead of a tagged version).",
		Remediation: "Replace the forbidden version with an authorized version format. Use semantic version tags (e.g., '1.2.3' or '~latest') instead of branch names or mutable references as configured in .plumber.yaml.",
		DocURL:      docsBaseURL + string(CodeIncludeForbiddenVersion),
		ControlName: "includesMustNotUseForbiddenVersions",
		Role:        RoleEntry,
		EntryKind:   EntryMutableDependency,
	},
	CodeTemplateMissing: {
		Code:        CodeTemplateMissing,
		Severity:    SeverityHigh,
		Title:       "Missing required template",
		Description: "A CI/CD template required by the configuration is not included in the pipeline. This means a mandatory workflow step is missing.",
		Remediation: "Add the required template to your .gitlab-ci.yml using 'include:' with the template path specified in your .plumber.yaml under pipelineMustIncludeTemplate.",
		DocURL:      docsBaseURL + string(CodeTemplateMissing),
		ControlName: "pipelineMustIncludeTemplate",
		Role:        RoleGate,
	},
	CodeTemplateOverridden: {
		Code:        CodeTemplateOverridden,
		Severity:    SeverityMedium,
		Title:       "Forbidden override of required template",
		Description: "A required CI/CD template is included but some of its job keys are overridden locally, which may alter the intended behavior.",
		Remediation: "Remove the local overrides on the template's jobs. If customization is needed, check if the template provides variables for configuration instead of overriding job keys directly.",
		DocURL:      docsBaseURL + string(CodeTemplateOverridden),
		ControlName: "pipelineMustIncludeTemplate",
		// Role: hygiene, not gate: an override may alter a required template without removing it; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeComponentMissing: {
		Code:        CodeComponentMissing,
		Severity:    SeverityHigh,
		Title:       "Missing required component",
		Description: "A CI/CD component required by the configuration is not included in the pipeline. This means a mandatory compliance check or security scan is missing.",
		Remediation: "Add the required component to your .gitlab-ci.yml using 'include:' with the component path specified in your .plumber.yaml under pipelineMustIncludeComponent.",
		DocURL:      docsBaseURL + string(CodeComponentMissing),
		ControlName: "pipelineMustIncludeComponent",
		Role:        RoleGate,
	},
	CodeComponentOverridden: {
		Code:        CodeComponentOverridden,
		Severity:    SeverityMedium,
		Title:       "Forbidden override of required component",
		Description: "A required CI/CD component is included but some of its job keys are overridden locally, which may alter the intended behavior of the compliance check.",
		Remediation: "Remove the local overrides on the component's jobs. If customization is needed, check if the component provides input variables for configuration instead of overriding job keys directly.",
		DocURL:      docsBaseURL + string(CodeComponentOverridden),
		ControlName: "pipelineMustIncludeComponent",
		// Role: hygiene, not gate: an override may alter a required component without removing it; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeSecurityJobWeakened: {
		Code:        CodeSecurityJobWeakened,
		Severity:    SeverityCritical,
		Title:       "Security job weakened",
		Description: "A security job in the pipeline has been weakened by setting allow_failure to true, overriding rules with when: never or when: manual, or setting when to manual. This can cause critical security scans to be skipped or require manual intervention.",
		Remediation: "Ensure security jobs run automatically and block the pipeline on failure. Remove allow_failure: true, do not override rules with when: never or when: manual, and do not set when: manual on security jobs.",
		DocURL:      docsBaseURL + string(CodeSecurityJobWeakened),
		ControlName: "securityJobsMustNotBeWeakened",
		Role:        RoleGate,
	},
	CodeUnverifiedScriptExecution: {
		Code:        CodeUnverifiedScriptExecution,
		Severity:    SeverityHigh,
		Title:       "Unverified script execution",
		Description: "A CI/CD job executes a script without integrity verification: pipe-to-shell (curl | bash), download-then-exec, redirect-then-exec, base64-decode-to-shell (Megalodon-style), or any command piped into bash/sh. An attacker can exfiltrate CI secrets via a compromised URL or obfuscated inline payload.",
		Remediation: "Download scripts to a file, verify checksum or signature on the same line, then execute. Avoid piping remote or encoded content directly into a shell. Vendor scripts in-repo or use trusted package managers.",
		DocURL:      docsBaseURL + string(CodeUnverifiedScriptExecution),
		ControlName: "pipelineMustNotExecuteUnverifiedScripts",
		Role:        RoleEntry,
		EntryKind:   EntryMutableDependency,
	},

	CodeDockerInDockerUsage: {
		Code:        CodeDockerInDockerUsage,
		Severity:    SeverityHigh,
		Title:       "Docker-in-Docker service detected",
		Description: "A CI/CD job uses a Docker-in-Docker (dind) service. On shared runners running in privileged mode, this enables container escape, lateral movement, and access to secrets from other jobs on the same runner.",
		Remediation: "Replace Docker-in-Docker with a safer alternative such as Kaniko or Buildah for building container images. These tools do not require privileged mode and avoid the security risks of running a Docker daemon inside a CI container.",
		DocURL:      docsBaseURL + string(CodeDockerInDockerUsage),
		ControlName: "pipelineMustNotUseDockerInDocker",
		// Role: privilege, not gate: a privileged dind service widens what a reached job can touch; it removes no review protection.
		Role: RolePrivilege,
	},
	CodeDockerInDockerInsecure: {
		Code:        CodeDockerInDockerInsecure,
		Severity:    SeverityHigh,
		Title:       "Docker-in-Docker with insecure daemon configuration",
		Description: "A CI/CD job uses Docker-in-Docker with an insecure daemon configuration. Setting DOCKER_TLS_CERTDIR to an empty string or using DOCKER_HOST with tcp://...:2375 disables TLS encryption between the CI job and the Docker daemon, allowing network-level eavesdropping and command injection.",
		Remediation: "If Docker-in-Docker is required, ensure TLS is enabled: do not set DOCKER_TLS_CERTDIR to an empty string, and use tcp://docker:2376 (TLS) instead of tcp://docker:2375 (plaintext). Prefer Kaniko or Buildah to avoid this pattern entirely.",
		DocURL:      docsBaseURL + string(CodeDockerInDockerInsecure),
		ControlName: "pipelineMustNotUseDockerInDocker",
		// Role: privilege, as ISSUE-412: an insecure dind daemon widens what a reached job exposes; it protects no entry.
		Role: RolePrivilege,
	},
	CodeComponentUnauthorizedSource: {
		Code:        CodeComponentUnauthorizedSource,
		Severity:    SeverityHigh,
		Title:       "Untrusted GitLab CI/CD component source",
		Description: "A GitLab CI/CD component is included from a source that is not trusted: not on an explicit allowlist, not under the scanned project's own namespace, not on the same GitLab instance (when that trust is enabled), and not one of GitLab's official namespaces on gitlab.com (when that trust is enabled). Components run arbitrary code with the job's full context (variables, secrets, CI_JOB_TOKEN), so an untrusted source increases supply chain attack risk.",
		Remediation: "Include components only from a trusted source: add it to .plumber.yaml under componentMustComeFromAuthorizedSources.trustedComponents, or rely on trustSameGroupComponents / trustSameInstanceComponents if it already lives in your own namespace or instance, or on trustGitlabOfficialComponents for GitLab's official gitlab.com/components/* and gitlab.com/gitlab-org/* components.",
		DocURL:      docsBaseURL + string(CodeComponentUnauthorizedSource),
		ControlName: "componentMustComeFromAuthorizedSources",
		// Role: hygiene, not entry: a source outside the authorized list is a trust policy finding; the pinning codes (ISSUE-402, ISSUE-404) anchor the path when the reference can change.
		Role: RoleHygiene,
	},
	CodeFunctionUnauthorizedSource: {
		Code:        CodeFunctionUnauthorizedSource,
		Severity:    SeverityHigh,
		Title:       "Untrusted GitLab CI/CD function reference",
		Description: "A GitLab CI/CD function (run:/func: step) is referenced from a source that is not trusted: not on an explicit allowlist and not under the scanned project's own namespace (when that trust is enabled). Functions run arbitrary code with the job's full context, the same supply chain exposure as CI/CD components.",
		Remediation: "Reference functions only from a trusted source: add it to .plumber.yaml under functionMustComeFromAuthorizedSources.trustedFunctions, or rely on trustSameGroupFunctions if it already lives in your own namespace.",
		DocURL:      docsBaseURL + string(CodeFunctionUnauthorizedSource),
		ControlName: "functionMustComeFromAuthorizedSources",
		// Role: hygiene, not entry: a source outside the authorized list is a trust policy finding; no pinning code exists yet for functions, so the finding stands alone.
		Role: RoleHygiene,
	},

	// Access and authorization controls (5xx)
	CodeBranchUnprotected: {
		Code:        CodeBranchUnprotected,
		Severity:    SeverityCritical,
		Title:       "Branch protection missing",
		Description: "A branch that should be protected according to the configuration has no protection rules. Unprotected branches allow direct pushes and force pushes, bypassing code review.",
		Remediation: "Enable branch protection in GitLab: Settings > Repository > Protected Branches. Add the branch with appropriate access levels for push and merge.",
		DocURL:      docsBaseURL + string(CodeBranchUnprotected),
		ControlName: "branchMustBeProtected",
		Role:        RoleGate,
	},
	CodeMRApprovalRulesBelowMinimum: {
		Code:        CodeMRApprovalRulesBelowMinimum,
		Severity:    SeverityHigh,
		Title:       "Merge request approval rule requires too few approvals",
		Description: "A merge request approval rule that covers all protected branches requires fewer approvals than the configured minimum, so a protected branch can be merged with too little review.",
		Remediation: "Raise the rule's required approvals in Settings > Merge requests > Approval rules to at least your configured minimum, or narrow the rule's scope if it is not meant to cover all protected branches.",
		DocURL:      docsBaseURL + string(CodeMRApprovalRulesBelowMinimum),
		ControlName: "mergeRequestApprovalRulesMustRequireMinimumApprovals",
		Role:        RoleGate,
	},
	CodeMRApprovalSettingsNonCompliant: {
		Code:        CodeMRApprovalSettingsNonCompliant,
		Severity:    SeverityHigh,
		Title:       "MR approval settings are not compliant",
		Description: "The project's merge request approval settings fall short of the configured expectations (authors or committers can approve, rules can be overridden per MR, no re-authentication, or approvals survive new commits), so approvals can be weakened at the project level regardless of any approval rule.",
		Remediation: "Tighten the project's approval settings in Settings > Merge requests: prevent approval by the author and by committers, prevent editing approval rules in merge requests, require re-authentication to approve, and remove approvals when new commits are added, as your policy requires.",
		DocURL:      docsBaseURL + string(CodeMRApprovalSettingsNonCompliant),
		ControlName: "mergeRequestApprovalSettingsMustBeCompliant",
		Role:        RoleGate,
	},
	CodeMRApprovalRulesAllBranchesMissing: {
		Code:        CodeMRApprovalRulesAllBranchesMissing,
		Severity:    SeverityHigh,
		Title:       "No approval rule covers all protected branches",
		Description: "No merge request approval rule applies to all protected branches, so a protected branch can exist with no required approval and be merged without review.",
		Remediation: "Add a merge request approval rule that applies to all protected branches in Settings > Merge requests > Approval rules.",
		DocURL:      docsBaseURL + string(CodeMRApprovalRulesAllBranchesMissing),
		ControlName: "mergeRequestApprovalRulesMustCoverAllProtectedBranches",
		Role:        RoleGate,
	},
	CodeBranchNonCompliant: {
		Code:        CodeBranchNonCompliant,
		Severity:    SeverityHigh,
		Title:       "Branch protection configuration not compliant",
		Description: "A protected branch does not meet the required protection settings (e.g., force push allowed, access levels too permissive, code owner approval not required).",
		Remediation: "Update branch protection settings in GitLab: Settings > Repository > Protected Branches. Ensure force push is disabled, access levels meet the minimum, and code owner approval is required per your .plumber.yaml configuration.",
		DocURL:      docsBaseURL + string(CodeBranchNonCompliant),
		ControlName: "branchMustBeProtected",
		Role:        RoleGate,
	},
	CodeTagUnprotected: {
		Code:        CodeTagUnprotected,
		Severity:    SeverityCritical,
		Title:       "Tag pattern not protected",
		Description: "Tags in use (all tags by default, or the configured patterns) are not fully protected: anyone with push access can move, delete or create a release tag, and ship code that consumers pinned to that tag, or that a tag-triggered release workflow publishes, without review.",
		Remediation: "Protect all tags with one rule. On GitLab: Settings > Repository > Protected tags, add `*` with Maintainers (or a narrower set) allowed to create. On GitHub: Settings > Rulesets > Rulesets, add an active tag ruleset targeting All tags with Restrict creations, Restrict updates and Restrict deletions, and grant your release automation a bypass. With namePatterns configured, target those patterns instead.",
		DocURL:      docsBaseURL + string(CodeTagUnprotected),
		ControlName: "tagMustBeProtected",
		Role:        RoleGate,
	},
	CodeMRSettingsNonCompliant: {
		Code:        CodeMRSettingsNonCompliant,
		Severity:    SeverityMedium,
		Title:       "MR settings are not compliant",
		Description: "The project's merge-request/merge settings (merge method, squash policy, merge trains, source-branch removal, the pipeline and thread merge gates, and related options) do not match the configured expectations, so merges can happen in a way the policy does not allow.",
		Remediation: "Align the project's merge-request settings in Settings > Merge requests with your policy: set the required merge method and squash option, toggle the merge-train, skipped-pipeline, discussion-resolution and source-branch-removal options, and set the \"Pipelines must succeed\" and \"All threads must be resolved\" merge checks to the expected values.",
		DocURL:      docsBaseURL + string(CodeMRSettingsNonCompliant),
		ControlName: "mergeRequestSettingsMustBeCompliant",
		// Role: hygiene, not gate: merge method and squash settings shape history, they remove no review protection.
		Role: RoleHygiene,
	},
	CodeProjectMemberQuota: {
		Code:        CodeProjectMemberQuota,
		Severity:    SeverityMedium,
		Title:       "Project member count is outside its role quota",
		Description: "The number of members holding a role in the project (Owner, Maintainer, Developer, or the total) is above the configured maximum or below the configured minimum, so access to the project is wider or thinner than the policy allows.",
		Remediation: "Review the project's members in Settings > Members: remove or downgrade members of a role that is over its quota, or add members of a role that is under it, so each role count falls within the configured bounds.",
		DocURL:      docsBaseURL + string(CodeProjectMemberQuota),
		ControlName: "numberOfProjectMembersMustRespectQuota",
		// Role: hygiene, not gate: how many people hold a role removes no review protection and opens no path by itself.
		Role: RoleHygiene,
	},
	CodeRunnerUnauthorized: {
		Code:        CodeRunnerUnauthorized,
		Severity:    SeverityHigh,
		Title:       "Job runs on a runner that is not authorized",
		Description: "A job the rule applies to (by default a job that reads secrets) asks for a runner outside the authorized list: it satisfies no authorized entry, asks for a forbidden label, or can be picked up by a runner GitHub or GitLab.com operates. Its secrets, signing keys and OIDC tokens then reach infrastructure the organization does not control.",
		Remediation: "Route the job to an authorized runner: on GitLab set its tags:, on GitHub its runs-on: labels or group, to a runner listed under jobsMustRunOnAuthorizedRunners.authorizedRunners in .plumber.yaml, without a forbidden label. If the runner is one of yours, add it to authorizedRunners.",
		DocURL:      docsBaseURL + string(CodeRunnerUnauthorized),
		ControlName: "jobsMustRunOnAuthorizedRunners",
		// Role: hygiene, not entry: a runner outside the authorized list is a trust policy finding, and no untrusted input reaches the job because of it (like ISSUE-101 and ISSUE-414).
		Role: RoleHygiene,
	},
	CodeRunnerUnknowable: {
		Code:        CodeRunnerUnknowable,
		Severity:    SeverityHigh,
		Title:       "Job's runner cannot be known before it runs",
		Description: "A job the rule applies to asks for a runner through an expression (a $VARIABLE in GitLab tags:, an input or variable in GitHub runs-on:), and whether it is authorized depends on the value the expression takes at run time. A variable is exactly how the runner rule would be bypassed.",
		Remediation: "Write the job's runner as literal labels (GitLab tags:, GitHub runs-on:), or keep the expression inside a label an authorized entry covers whatever its value (runs-on=${{ github.run_id }} under runs-on=*). A matrix value is expanded and judged per combination.",
		DocURL:      docsBaseURL + string(CodeRunnerUnknowable),
		ControlName: "jobsMustRunOnAuthorizedRunners",
		// Role: hygiene, like ISSUE-511: a runner the YAML does not fix is a trust policy finding, not a way in for untrusted input.
		Role: RoleHygiene,
	},
	CodeSecurityPolicyProjectNotSet: {
		Code:        CodeSecurityPolicyProjectNotSet,
		Severity:    SeverityCritical,
		Title:       "Missing security policy source on project",
		Description: "The project does not directly link the expected GitLab security policy project (none is linked, or a different one than the configured expectation). This checks the project's own link only, so a security policy source inherited from a parent group is not detected.",
		Remediation: "Link the expected security policy project in Settings > Security & Compliance > Policies (or set it via the API). If your policies are enforced at a parent group and inherited, this project-scoped check will not see them, so link at the project level too or disable this control. Security policies require GitLab Ultimate.",
		DocURL:      docsBaseURL + string(CodeSecurityPolicyProjectNotSet),
		ControlName: "projectMustHaveSecurityPolicySource",
		Role:        RoleGate,
	},
	CodeTemplateInjection: {
		Code:        CodeTemplateInjection,
		Severity:    SeverityCritical,
		Title:       "Template injection in workflow script",
		Description: "A GitHub Actions workflow inlines user-controlled template expressions (github.event.*, github.head_ref, ...) directly into a `run:` shell script. Attacker-controlled values such as PR titles, issue bodies or fork branch names can break out of the intended string and execute arbitrary commands with the job's secrets.",
		Remediation: "Move the template expression into an `env:` binding first, then reference the environment variable from the shell (`\"$TITLE\"`). Shell expansion of a bound variable quotes the value and neutralises injection payloads.",
		DocURL:      docsBaseURL + string(CodeTemplateInjection),
		ControlName: "workflowMustNotInjectUserInputInScripts",
		Role:        RoleEntry,
		EntryKind:   EntryUntrustedExpression,
	},
	CodeInsecureCommands: {
		Code:        CodeInsecureCommands,
		Severity:    SeverityHigh,
		Title:       "Deprecated workflow commands re-enabled",
		Description: "A GitHub Actions job re-enables the deprecated `::set-env::` / `::add-path::` workflow commands via ACTIONS_ALLOW_UNSECURE_COMMANDS. Those commands were disabled after CVE-2020-15228 because attacker-controlled log output can rewrite the running job's environment and PATH.",
		Remediation: "Remove the `ACTIONS_ALLOW_UNSECURE_COMMANDS` environment variable. Use the `$GITHUB_ENV` and `$GITHUB_PATH` files explicitly when you need to propagate values, and validate any untrusted content before writing to them.",
		DocURL:      docsBaseURL + string(CodeInsecureCommands),
		ControlName: "workflowMustNotReEnableInsecureCommands",
		// Role: gate, not entry: it re-opens a path for untrusted log output but proves no untrusted value reaches it; gate is the smaller loss.
		Role: RoleGate,
	},
	CodeBotConditions: {
		Code:        CodeBotConditions,
		Severity:    SeverityHigh,
		Title:       "Workflow gates behaviour on a spoofable actor/bot check",
		Description: "A GitHub Actions workflow gates behaviour on `github.actor`, `github.triggering_actor` or equivalent identity strings (`dependabot[bot]`, `renovate[bot]`, a specific username) without cryptographic backing. Those values are filled from whoever opened or synchronised the PR: an attacker can open a fork PR using a crafted username, or in some trigger types the `actor` field reflects the fork author, not the verified bot. Any step that trusts such a check (`if: github.actor == 'dependabot[bot]'`) can be bypassed by a malicious contributor forging the right login.",
		Remediation: "Never grant elevated behaviour based on `github.actor` / `github.triggering_actor` alone. For Dependabot-specific flows use the `pull_request` event with a separate privileged workflow triggered by `pull_request_target` only after a manual review, or rely on branch protections. For bots, verify the commit signature/author via git rather than the GitHub actor string.",
		DocURL:      docsBaseURL + string(CodeBotConditions),
		ControlName: "workflowMustNotTrustSpoofableActorChecks",
		Role:        RoleGate,
	},
	CodeUnsoundCondition: {
		Code:        CodeUnsoundCondition,
		Severity:    SeverityMedium,
		Title:       "Unsound `if:` condition (tautology, contradiction, or missing ${{ }})",
		Description: "A GitHub Actions `if:` expression contains a pattern that cannot be evaluated as intended: a tautology (`always() || ...`, `true == true`), a contradiction (`false && anything`), or a bare boolean string that is not wrapped in `${{ }}` (GitHub parses it as the literal string \"true\" / \"false\", which is always truthy). The gate the author thought they installed is not actually there: the step/job runs unconditionally (or never), usually silently.",
		Remediation: "Review the condition: remove dead branches (`always()` short-circuits OR), wrap every template expression in `${{ … }}`, and prefer simple comparisons over nested constructs. For debugging, `if: ${{ github.event_name == 'push' }}` is safer than `if: github.event_name == 'push'` which often parses as the literal string.",
		DocURL:      docsBaseURL + string(CodeUnsoundCondition),
		ControlName: "workflowConditionsMustBeSound",
		// Role: hygiene, not gate: a broken if: may or may not guard anything; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeUnsoundContains: {
		Code:        CodeUnsoundContains,
		Severity:    SeverityMedium,
		Title:       "`contains()` built-in misused (argument order or type)",
		Description: "A GitHub Actions expression calls `contains()` with arguments in the wrong order or of incompatible types. The signature is `contains(haystack, needle)`: passing a single string as the first argument and a whole expression as the second inverts the semantics and the gate never matches the intended case. A common failure mode is `contains('main', github.ref)`: the literal `'main'` does not contain the full ref `refs/heads/main`, so the check always fails even on the `main` branch.",
		Remediation: "Use `contains(github.ref, 'refs/heads/main')`: the ref is the haystack, the branch name is the needle. For filter lists, convert to a set: `contains(fromJSON('[\"main\", \"release\"]'), github.ref_name)` makes the intent explicit.",
		DocURL:      docsBaseURL + string(CodeUnsoundContains),
		ControlName: "workflowContainsCallsMustBeSound",
		// Role: hygiene, not gate: a misused contains() may or may not guard anything; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeUnsafeGithubContextDump: {
		Code:        CodeUnsafeGithubContextDump,
		Severity:    SeverityHigh,
		Title:       "Entire `github` context serialised with toJson(github)",
		Description: "A `run:` step, env binding or action input serialises the whole `github` context (or `github.event`) with `toJson(...)`. The resulting JSON carries every user-controllable field GitHub exposes (PR title, issue body, fork branch name, commit message) bundled with metadata the workflow might otherwise believe is trusted. Any downstream consumer (log line, third-party action, HTTP header) then sees a payload that is trivially shell-injectable under a privileged trigger (`pull_request_target`, `workflow_run`). Same risk class as ISSUE-207 template-injection, but the dump form is worse: a single `echo $JSON` leaks the full attack surface rather than one field.",
		Remediation: "Never pass the `github` context whole. Extract the exact fields you need into named `env:` bindings first (`env: { PR_TITLE: ${{ github.event.pull_request.title }} }`), then reference the environment variable from the shell: expansion quotes the value automatically. If the downstream tool genuinely requires JSON, build it explicitly from the named fields with `jq -n --arg title \"$PR_TITLE\" '{title: $title}'`.",
		DocURL:      docsBaseURL + string(CodeUnsafeGithubContextDump),
		ControlName: "workflowMustNotExportEntireGitHubContext",
		Role:        RoleEntry,
		EntryKind:   EntryUntrustedExpression,
	},
	CodeUnpinnedPackageInstall: {
		Code:        CodeUnpinnedPackageInstall,
		Severity:    SeverityMedium,
		Title:       "Package installed without a pinned version or lockfile",
		Description: "A `run:` step invokes `pip install PKG` or `npm install PKG` without a pinned version (`pip install pkg==1.2.3`, `npm install pkg@1.2.3`) and without a lockfile install (`pip install -r requirements.txt`, `npm ci`). Every run then resolves whatever is latest on the registry at execution time: a window exploited repeatedly by typosquat and maintainer-account compromise attacks. Lockfiles (`package-lock.json`, `poetry.lock`, `pdm.lock`, …) combined with `npm ci` / `pip install -r requirements.txt --require-hashes` turn every run into a reproducible, verifiable install.",
		Remediation: "Replace `pip install pkg` with `pip install -r requirements.txt` (with hashes generated via `pip-compile --generate-hashes`) or pin every package explicitly: `pip install 'pkg==1.2.3'`. Replace `npm install pkg` with `npm ci` once the lockfile is committed. Enable Dependabot or Renovate on the locked manifest so upgrades still flow, reviewed, rather than silently.",
		DocURL:      docsBaseURL + string(CodeUnpinnedPackageInstall),
		ControlName: "workflowMustPinPackageInstalls",
		// Role: hygiene, not entry: a package registry is no action or image ref and the facts layer anchors no path on it; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeTemplateInjectionVars: {
		Code:        CodeTemplateInjectionVars,
		Severity:    SeverityLow,
		Title:       "Maintainer-adjacent template (`vars.*` or `inputs.*`) expanded into a shell script",
		Description: "A `run:` step inlines a `${{ vars.X }}` or `${{ inputs.X }}` expression directly into the shell command. `vars` values come from repository / organisation / environment variables set by maintainers; `inputs` values come from the caller of a reusable workflow. Neither is PR-author-controlled by default (ISSUE-207 covers that case), but both flip to attacker-controlled under specific conditions: a compromised maintainer account, a misconfigured org-level variable, or a caller workflow that proxies `github.event.*` into a reusable-workflow input. The canonical remediation is identical to ISSUE-207: bind the value through `env:` first, then reference the environment variable from the shell so expansion quotes it automatically.",
		Remediation: "Replace `${{ vars.X }}` / `${{ inputs.X }}` in the `run:` body with an `env:` binding plus `$X` dereference. Example: `env: { REGISTRY: ${{ vars.REGISTRY }} }` at the step, then `docker login \"$REGISTRY\"` in the script.",
		DocURL:      docsBaseURL + string(CodeTemplateInjectionVars),
		ControlName: "workflowMustNotInjectVarsInScripts",
		// Role: hygiene, not entry: vars.* and inputs.* are maintainer-set, not untrusted input; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeGitHubEnvInjection: {
		Code:        CodeGitHubEnvInjection,
		Severity:    SeverityHigh,
		Title:       "Untrusted content written to $GITHUB_ENV or $GITHUB_PATH",
		Description: "A GitHub Actions `run:` step appends a user-controlled value (PR title, issue body, fork branch name, ...) to `$GITHUB_ENV` or `$GITHUB_PATH`. The appended value becomes an environment variable or PATH entry for every subsequent step in the job. An attacker who controls the value can override existing variables (for example `NODE_OPTIONS=--require=./exfil.js`) or inject a malicious directory at the front of PATH, hijacking any later `npm`, `bash`, etc. invocation and exfiltrating secrets from privileged triggers.",
		Remediation: "Do not write user-controlled values into `$GITHUB_ENV` or `$GITHUB_PATH`. If you must propagate a value derived from user input, bind it through an `env:` block first (`env: { TITLE: ${{ github.event.issue.title }} }`) and validate/escape it before writing, or pass it as a step output instead. Restrict workflows touching these files to non-PR triggers when possible.",
		DocURL:      docsBaseURL + string(CodeGitHubEnvInjection),
		ControlName: "workflowMustNotWriteUntrustedContentToGitHubEnv",
		Role:        RoleEntry,
		EntryKind:   EntryUntrustedExpression,
	},
	CodeArtipacked: {
		Code:        CodeArtipacked,
		Severity:    SeverityLow,
		Title:       "Checkout persists credentials in .git/config (latent)",
		Description: "A GitHub Actions job runs `actions/checkout` without disabling credential persistence. By default the action writes GITHUB_TOKEN into the cloned repository's .git/config, where it survives for the lifetime of the job. On its own this is latent hygiene: the token is discarded when the job ends. It becomes a demonstrable leak only when a later step packs `.git` into an uploaded artifact (escalated to ISSUE-310) or when fork-controlled code runs in the job (covered by ISSUE-802 / ISSUE-804).",
		Remediation: "Add `with: { persist-credentials: false }` on every `uses: actions/checkout@*` step unless the job legitimately needs to push back. When push is required, scope the token with an explicit `permissions:` block.",
		DocURL:      docsBaseURL + string(CodeArtipacked),
		ControlName: "checkoutMustNotPersistCredentials",
		Role:        RolePrivilege,
	},
	CodeArtipackedExfiltrated: {
		Code:        CodeArtipackedExfiltrated,
		Severity:    SeverityHigh,
		Title:       "Persisted checkout credentials packed into an uploaded artifact",
		Description: "A GitHub Actions job runs `actions/checkout` with credential persistence enabled and then a later `actions/upload-artifact` step uploads a `.git`-inclusive path (the workspace root, `.`, or a path naming `.git`). The GITHUB_TOKEN written into `.git/config` is packed into the artifact, which is downloadable (anonymously, on public repos), so the token is exfiltrable. This is the canonical, demonstrable ArtiPACKED leak.",
		Remediation: "Add `with: { persist-credentials: false }` on the `actions/checkout@*` step, or upload a scoped path that excludes `.git` (e.g. `path: dist/` instead of `path: .`). When push is required, scope the token with an explicit `permissions:` block.",
		DocURL:      docsBaseURL + string(CodeArtipackedExfiltrated),
		ControlName: "checkoutMustNotPersistCredentials",
		Role:        RolePrivilege,
	},
	CodeUnredactedSecrets: {
		Code:        CodeUnredactedSecrets,
		Severity:    SeverityHigh,
		Title:       "Secret dereferenced via fromJSON bypasses log redaction",
		Description: "A GitHub Actions workflow dereferences a secret value with `fromJSON(secrets.X).y`: once fromJSON parses the secret, the inner fields are fresh strings GitHub does not recognise as masked values. Anything that echoes the sub-field (print, log, HTTP header, error message) leaks the plaintext to the job log.",
		Remediation: "Pass structured secrets through `env:` bindings that reference each leaf individually (`env: { API_KEY: ${{ secrets.MY_API_KEY }} }`) so log redaction keeps working. If a JSON blob must be split, do it inside a step that never echoes the result and writes only the necessary parts back to the environment.",
		DocURL:      docsBaseURL + string(CodeUnredactedSecrets),
		ControlName: "workflowMustNotUnredactSecretsViaFromJSON",
		Role:        RolePrivilege,
	},
	CodeUndocumentedPermissions: {
		Code:        CodeUndocumentedPermissions,
		Severity:    SeverityMedium,
		Title:       "Workflow has no explicit `permissions:` block",
		Description: "A GitHub Actions workflow declares neither a workflow-level nor per-job `permissions:` block. The runner then falls back to the repository-wide default GITHUB_TOKEN permissions (often `contents: write` or `read-all`), giving every step more authority than it needs. Any compromise (unpinned action, template-injection, cache poisoning) inherits the full default scope.",
		Remediation: "Declare the narrowest permissions explicitly: `permissions: { contents: read }` at the workflow level and widen per-job only when a step needs to push, comment on issues, etc. This enforces the principle of least privilege regardless of the repo default setting.",
		DocURL:      docsBaseURL + string(CodeUndocumentedPermissions),
		ControlName: "workflowsMustDeclarePermissions",
		// Role: privilege, not hygiene: the fallback default token permissions widen what a reached job holds.
		Role: RolePrivilege,
	},
	CodeSecretsDynamicIndex: {
		Code:        CodeSecretsDynamicIndex,
		Severity:    SeverityLow,
		Title:       "Secret accessed via a dynamic index `secrets[expr]`",
		Description: "A workflow reads `${{ secrets[expr] }}` where `expr` is not a quoted literal, typically an `env.VAR_NAME`, `inputs.NAME`, or a computed expression. The dynamic form lets the runtime resolve the secret name at execution, which effectively hands read access to every secret the job can see to whatever source controls `expr`. When `expr` comes from a maintainer-controlled env binding the risk is theoretical, but the pattern is brittle: a rename of the named secret, or a later refactor that introduces a template expression at the indexed position, silently promotes the weakness. Prefer naming each secret directly so the grant surface is explicit in the workflow source.",
		Remediation: "Replace `${{ secrets[env.X] }}` with a direct reference `${{ secrets.EXPECTED_NAME }}`. When a matrix really needs to select among N secrets, split the job into N copies with static names rather than indexing; the verbosity is worth the reviewability.",
		DocURL:      docsBaseURL + string(CodeSecretsDynamicIndex),
		ControlName: "workflowMustNotIndexSecretsDynamically",
		Role:        RolePrivilege,
	},
	CodeGitHubAppSkipRevoke: {
		Code:        CodeGitHubAppSkipRevoke,
		Severity:    SeverityHigh,
		Title:       "GitHub App token issued with revocation disabled",
		Description: "A workflow step that mints a GitHub App installation token (e.g. `actions/create-github-app-token`) sets `skip-token-revoke: true`. That keeps the minted token alive after the workflow finishes, which turns a scoped, short-lived credential into a long-lived one. Any later leak (log fragment, restored cache, exfiltrated artefact) hands the attacker a working token well after the run completes, instead of getting back a revoked one.",
		Remediation: "Remove the `skip-token-revoke: true` input (the default is to revoke). Only keep revocation disabled for workflows that legitimately need to hand the token to a downstream step launched after this workflow, and even then, prefer re-minting it fresh in the downstream workflow.",
		DocURL:      docsBaseURL + string(CodeGitHubAppSkipRevoke),
		ControlName: "githubAppTokensMustBeRevokedOnExit",
		Role:        RolePrivilege,
	},
	CodeSecretsOutsideEnv: {
		Code:        CodeSecretsOutsideEnv,
		Severity:    SeverityMedium,
		Title:       "Deploy / release job uses secrets without an `environment:` gate",
		Description: "A GitHub Actions job that consumes production secrets (deploy, release, publish) does not declare an `environment:` field. Environments are the gatekeeper GitHub exposes for required reviewers, wait timers, and deployment branch rules: without one, any caller on the configured trigger goes straight to the secret-bearing step, no human-in-the-loop. Combined with a spoofable trigger (ISSUE-802) or an over-broad branch pattern, the secret can be exfiltrated without any review.",
		Remediation: "Put production secrets behind environments. Attach the environment to the deploy job (`environment: production`) and configure required reviewers / wait timers on the environment in the repository settings.",
		DocURL:      docsBaseURL + string(CodeSecretsOutsideEnv),
		ControlName: "deployJobsMustUseEnvironmentGate",
		Role:        RoleGate,
	},
	CodeOverprovisionedSecrets: {
		Code:        CodeOverprovisionedSecrets,
		Severity:    SeverityCritical,
		Title:       "Entire secrets context exported via toJson(secrets)",
		Description: "A GitHub Actions workflow serialises the whole `secrets` context with `toJson(secrets)` or `toJSON(secrets)` and pipes the result into a step's environment, run script, or `with:` input. The resulting string contains every secret the job has access to (repository, organisation and environment) and travels through whatever downstream consumer the step passes it to (a third-party action, a remote server, a log line). Even with GitHub's automatic log redaction, a single `echo` of the JSON payload has been enough to leak tokens in past supply-chain incidents; a compromised reusable action sees them directly regardless of logging.",
		Remediation: "Pass only the specific secrets the step needs, by name: `env: { TOKEN: ${{ secrets.NPM_TOKEN }} }`. If the step forwards credentials to a reusable workflow, name each one in the `secrets:` block of the call rather than using `toJson(secrets)`.",
		DocURL:      docsBaseURL + string(CodeOverprovisionedSecrets),
		ControlName: "workflowMustNotExportEntireSecretsContext",
		Role:        RolePrivilege,
	},
	CodeSecretsInherit: {
		Code:        CodeSecretsInherit,
		Severity:    SeverityHigh,
		Title:       "Reusable workflow called with `secrets: inherit`",
		Description: "A GitHub Actions job calls a reusable workflow (`jobs.<name>.uses: owner/repo/.github/workflows/x.yml@ref`) with `secrets: inherit`. The call forwards every secret visible to the caller (repo, organisation, environment) to the reusable workflow, regardless of what the reusable workflow actually needs. A compromise of the reusable workflow (upstream maintainer account, malicious PR merged on the reusable side, tag retag) then sees the full secret surface of every caller.",
		Remediation: "Replace `secrets: inherit` with an explicit mapping that names only the secrets the reusable workflow needs: `secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`. For internal reusable workflows hosted in the same repository the risk is lower but the principle stands: narrow the scope so a future incident exposes a minimum.",
		DocURL:      docsBaseURL + string(CodeSecretsInherit),
		ControlName: "reusableWorkflowsMustNotInheritSecrets",
		Role:        RolePrivilege,
	},
	CodeDangerousTriggers: {
		Code:        CodeDangerousTriggers,
		Severity:    SeverityCritical,
		Title:       "Dangerous workflow trigger",
		Description: "A GitHub Actions job is reachable via a trigger that runs with the base repository's secrets while being influenceable by an unprivileged caller (`workflow_run`, `issue_comment`, `pull_request_review`, `pull_request_review_comment`, `discussion`, `discussion_comment`, `gollum`, `fork`) AND it checks out fork-controlled code. The `pull_request_target` case is owned by ISSUE-804 (pull-request-target-with-head-checkout). This is the same exploit class as the March 2025 tj-actions/changed-files supply-chain compromise (CVE-2025-30066).",
		Remediation: "Prefer the standard `pull_request` trigger unless access to base-repo secrets is strictly required. If a secret-bearing trigger is necessary, never check out fork content and never render github.event.* / github.head_ref into shell commands. For `workflow_run`, keep the job restricted to non-secret-bearing steps.",
		DocURL:      docsBaseURL + string(CodeDangerousTriggers),
		ControlName: "workflowMustNotUseDangerousTriggers",
		Role:        RoleEntry,
		EntryKind:   EntryPRTarget,
	},
	CodeAnonymousDefinition: {
		Code:        CodeAnonymousDefinition,
		Severity:    SeverityLow,
		Title:       "Workflow has no explicit name",
		Description: "A GitHub Actions workflow file omits the top-level `name:` field, so GitHub falls back to the file path in the Actions UI, pull-request checks, required-status-check rules, and audit logs. In a repository with many workflows this makes dashboards harder to read and, more importantly, causes the required-status-check settings to bind to file paths that change with renames, silently disabling a compliance gate.",
		Remediation: "Add a human-readable `name: <descriptive-name>` at the top of every workflow. Keep the name stable so branch protections and required status checks continue to match after renames.",
		DocURL:      docsBaseURL + string(CodeAnonymousDefinition),
		ControlName: "workflowsMustHaveExplicitName",
		Role:        RoleHygiene,
	},
	CodeInvalidWorkflow: {
		Code:        CodeInvalidWorkflow,
		Severity:    SeverityLow,
		Title:       "Workflow file is not valid",
		Description: "A file under `.github/workflows` cannot be parsed as a workflow by Plumber's own parser (an undefined YAML anchor, a tab-indented block, a duplicate key, a syntax error). GitHub shows a workflow file it cannot read as invalid on the Actions tab and does not run it, so whatever that workflow was meant to do, a test, a security scan, a release gate, never happens, and nothing else in the repository notices. Only a YAML parse failure is reported: a well-formed file GitHub still rejects on its own schema checks, such as a job without runs-on, is out of scope.",
		Remediation: "Open the Actions tab, read the error GitHub reports for the file, and fix it: define a YAML anchor in the same file before using it, or inline the block; GitHub Actions resolves anchors only within one file. Then confirm the workflow appears without the invalid-workflow banner.",
		DocURL:      docsBaseURL + string(CodeInvalidWorkflow),
		ControlName: "workflowsMustBeValid",
		Role:        RoleHygiene,
	},
	CodeWorkflowMisfeature: {
		Code:        CodeWorkflowMisfeature,
		Severity:    SeverityMedium,
		Title:       "Workflow uses a known misfeature pattern",
		Description: "A GitHub Actions workflow uses a pattern that is supported but widely considered harmful: `shell: cmd` / `shell: powershell` on Windows runners (legacy shells, weak quoting, historical CVEs), an inline pip/gem/bundler install against a network URL, or an `actions/upload-artifact` of the checkout directory (leaks `.git` including tokens if ISSUE-307 artipacked also fires).",
		Remediation: "Switch Windows jobs to `shell: pwsh`. Vendor dependencies or use a pinned install step with checksums. Never upload the checkout directory as an artefact: upload the build output only.",
		DocURL:      docsBaseURL + string(CodeWorkflowMisfeature),
		ControlName: "workflowMustNotUseKnownMisfeatures",
		Role:        RoleHygiene,
	},
	CodeWorkflowObfuscation: {
		Code:        CodeWorkflowObfuscation,
		Severity:    SeverityHigh,
		Title:       "Workflow script contains obfuscation (zero-width / bidi / non-ASCII homoglyphs)",
		Description: "A GitHub Actions `run:` script or an expression carries invisible characters: zero-width spaces, bidirectional override codepoints (Trojan Source, CVE-2021-42574), or homoglyph identifiers mixing Cyrillic / Greek letters with Latin. The rendered source reads harmless on GitHub while the runner executes a different instruction. This was seen in the wild in backdoored npm / PyPI packages and has been documented as a supply-chain attack primitive since 2021.",
		Remediation: "Strip non-ASCII characters from workflow scripts and expression references unless strictly necessary (localised strings, user-facing labels). Enable `.gitattributes` pre-commit checks that block zero-width and bidirectional Unicode in source files.",
		DocURL:      docsBaseURL + string(CodeWorkflowObfuscation),
		ControlName: "workflowMustNotContainObfuscation",
		// Role: hygiene, not entry: obfuscated script content matches no entry kind the facts layer produces; hygiene is the smaller loss.
		Role: RoleHygiene,
	},
	CodeUseTrustedPublishing: {
		Code:        CodeUseTrustedPublishing,
		Severity:    SeverityHigh,
		Title:       "Publish step relies on a static token instead of OIDC trusted publishing",
		Description: "A GitHub Actions workflow publishes to PyPI, npm, or Maven Central using a long-lived `API_TOKEN` / `NPM_TOKEN` / `OSSRH_USERNAME` secret instead of OIDC-backed trusted publishing. Static publish tokens are reusable from anywhere they leak to (logs, build caches, malicious dependencies), whereas OIDC tokens are short-lived and bound to a specific repository / environment / workflow.",
		Remediation: "Migrate to trusted publishing: for PyPI set a publisher in the project settings and drop the token; for npm use the `--provenance` flag with OIDC; for Maven Central use the Sonatype portal's trusted publishing. Delete the static token once OIDC is live.",
		DocURL:      docsBaseURL + string(CodeUseTrustedPublishing),
		ControlName: "publishWorkflowsMustUseOidcTrustedPublishing",
		// Role: privilege, not hygiene: a static publish token is a long-lived credential the reached job holds.
		Role: RolePrivilege,
	},
	CodeDependabotMissingCooldown: {
		Code:        CodeDependabotMissingCooldown,
		Severity:    SeverityLow,
		Title:       "Dependabot ecosystem has no cooldown window",
		Description: "An update ecosystem in `.github/dependabot.yml` declares no `cooldown:` block. Dependabot then opens a PR the instant a new upstream version is published, including when that version was uploaded minutes ago by a compromised maintainer account. A cooldown window (48–72 hours is common) gives the security-advisory pipeline time to flag a bad release before the automation merges it.",
		Remediation: "Add a `cooldown:` block to each update ecosystem: for example `cooldown: { default-days: 3, semver-major-days: 7, include: [\"*\"] }`. Adjust the window to fit the project's patching tolerance but never skip it for ecosystems that auto-merge.",
		DocURL:      docsBaseURL + string(CodeDependabotMissingCooldown),
		ControlName: "dependabotEcosystemsMustHaveCooldown",
		Role:        RoleHygiene,
	},
	CodeDependencyUpdateToolMissing: {
		Code:        CodeDependencyUpdateToolMissing,
		Severity:    SeverityMedium,
		Title:       "Repository has workflows but no dependency update tool",
		Description: "The repository ships CI/CD workflows but neither `.github/dependabot.yml` nor `renovate.json` / `.renovaterc` is configured. Dependencies then drift as upstream security patches land: nothing opens the PRs that would pull them in. On a project with any third-party action pinning (which every sane workflow does), this means SHA pins go stale and every unpatched CVE for the pinned versions stays unreachable until a human remembers to refresh the locks.",
		Remediation: "Add `.github/dependabot.yml` with at minimum `package-ecosystem: github-actions` and your primary language ecosystem (npm, pip, gomod, etc.). For more configurable flows prefer Renovate: `npx -y renovate-config-validator` validates a `renovate.json` before commit.",
		DocURL:      docsBaseURL + string(CodeDependencyUpdateToolMissing),
		ControlName: "repositoriesMustConfigureDependencyUpdates",
		Role:        RoleHygiene,
	},
	CodeSASTWorkflowMissing: {
		Code:        CodeSASTWorkflowMissing,
		Severity:    SeverityLow,
		Title:       "No static analysis scanner runs in CI",
		Description: "None of the repository's workflows invokes a recognised SAST scanner (CodeQL, Semgrep, SonarQube, Trivy config scan, Snyk, FOSSA, etc.). Static analysis catches whole vulnerability classes (injection, unsafe deserialisation, crypto misuse) before they reach production; leaving it out of CI means the only gate is manual review, which misses regressions exactly when the diff is large.",
		Remediation: "Add a workflow that runs CodeQL (`github/codeql-action/init` + `analyze`, free for public repos), Semgrep, or an equivalent SAST scanner on pushes to the default branch and on pull requests. Enable GitHub's code-scanning alerts so findings open issues rather than sit in log output.",
		DocURL:      docsBaseURL + string(CodeSASTWorkflowMissing),
		ControlName: "repositoriesMustRunSAST",
		Role:        RoleHygiene,
	},
	CodeSecurityPolicyMissing: {
		Code:        CodeSecurityPolicyMissing,
		Severity:    SeverityLow,
		Title:       "Repository has no SECURITY.md policy file",
		Description: "The repository has no `SECURITY.md` (nor `.github/SECURITY.md`, nor `docs/SECURITY.md`) documenting the vulnerability disclosure process. Researchers who find an issue have no public contact beyond opening a GitHub issue, which defeats coordinated disclosure and teaches them to dump vulnerabilities in the open. The file can be short: two lines naming the contact channel and the expected response window are enough to move reports off the public tracker.",
		Remediation: "Add a `SECURITY.md` at the repo root or under `.github/`. GitHub ships a template (New file → security policy). Include: the supported versions, the reporting channel (email / security@ / private advisory), the expected first-response SLA, and any bounty / safe-harbour terms the project honours.",
		DocURL:      docsBaseURL + string(CodeSecurityPolicyMissing),
		ControlName: "repositoriesMustPublishSecurityPolicy",
		Role:        RoleHygiene,
	},
	CodeDependabotInsecureExec: {
		Code:        CodeDependabotInsecureExec,
		Severity:    SeverityCritical,
		Title:       "Dependabot re-enables insecure external code execution",
		Description: "The repository's `.github/dependabot.yml` sets `insecure-external-code-execution: allow` for one of its update ecosystems. Dependabot will then execute install / postinstall hooks from every candidate dependency version during its version-resolution passes, giving any compromised upstream package a path to run arbitrary code in the Dependabot runner, which holds privileged access to the repository via a non-auditable push token. This is the option Dependabot itself documents as dangerous and defaults to `deny`.",
		Remediation: "Remove the `insecure-external-code-execution: allow` entry. If a specific ecosystem genuinely requires executing upstream scripts to resolve versions, scope the allowance narrowly with `enable-beta-ecosystems: false` and pair it with a dedicated runner isolation review; do not set it repository-wide.",
		DocURL:      docsBaseURL + string(CodeDependabotInsecureExec),
		ControlName: "dependabotMustNotAllowInsecureExternalCodeExecution",
		// Role: gate. Dependabot runs the hooks on its own schedule, outside
		// the pipeline, so the risk needs no CI path to reach it.
		Role: RoleGate,
	},
	CodeMissingConcurrency: {
		Code:        CodeMissingConcurrency,
		Severity:    SeverityMedium,
		Title:       "Workflow has no concurrency block",
		Description: "A GitHub Actions workflow declares no `concurrency:` block at either the workflow or the job level. Without it, concurrent pushes to the same branch (common during rebases and force-pushes) start parallel runs that race on caches, artifact uploads, and external state, and burn runner minutes. When the workflow deploys, it can also land stale state by overtaking a newer run.",
		Remediation: "Add a `concurrency` block that groups runs by ref: `concurrency: { group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true }`. For deploy workflows, keep `cancel-in-progress: false` so an in-flight deploy finishes cleanly.",
		DocURL:      docsBaseURL + string(CodeMissingConcurrency),
		ControlName: "workflowsMustDeclareConcurrency",
		Role:        RoleHygiene,
	},
	CodePullRequestTargetWithHeadCheckout: {
		Code:        CodePullRequestTargetWithHeadCheckout,
		Severity:    SeverityCritical,
		Title:       "pull_request_target workflow explicitly checks out the PR head",
		Description: "A workflow triggered by `pull_request_target` calls `actions/checkout` with an explicit `ref:` pointing at the pull request's head (e.g. `github.event.pull_request.head.sha`, `github.head_ref`). This is the exact pattern behind the March 2025 tj-actions/changed-files compromise (CVE-2025-30066): the workflow has access to the base repository's secrets AND it executes code controlled by the PR author. Any shell step that runs after the checkout is a direct path to secret exfiltration. Unlike the broader dangerous-triggers check (ISSUE-802) which flags the trigger itself, this rule flags the actual exploitable combination.",
		Remediation: "Either switch to the standard `pull_request` event (runs in the fork's context, no base-repo secrets), or remove the explicit `ref:` input so `actions/checkout` falls back to the base repository's SHA. If cross-context code must be examined, split the job: a small pull_request_target job gathers metadata, then hands off to a separate pull_request workflow that executes the fork code.",
		DocURL:      docsBaseURL + string(CodePullRequestTargetWithHeadCheckout),
		ControlName: "pullRequestTargetMustNotCheckoutHead",
		Role:        RoleEntry,
		EntryKind:   EntryPRTarget,
	},
	CodeRequiredActionMissing: {
		Code:        CodeRequiredActionMissing,
		Severity:    SeverityHigh,
		Title:       "Required action or reusable workflow is missing",
		Description: "A GitHub action or reusable workflow declared as required in `workflowMustIncludeRequiredActions.requiredGroups` is not referenced by any job or step in the project's `.github/workflows/` files. The missing reference means a mandatory security scan, compliance check, or organization-wide workflow is not actually running on this repository.",
		Remediation: "Add a `uses: <owner>/<repo>[@<ref>]` step that references the required action, or a `jobs.<name>.uses: <owner>/<repo>/.github/workflows/<file>.yml@<ref>` job that calls the required reusable workflow. The exact path declared in `.plumber.yaml` under `workflowMustIncludeRequiredActions` is matched ref-agnostically, so any pinned ref works.",
		DocURL:      docsBaseURL + string(CodeRequiredActionMissing),
		ControlName: "workflowMustIncludeRequiredActions",
		Role:        RoleGate,
	},
	CodeExcessivePermissions: {
		Code:        CodeExcessivePermissions,
		Severity:    SeverityHigh,
		Title:       "Excessive workflow permissions",
		Description: "A GitHub Actions job's effective permissions block grants `write-all`, giving its GITHUB_TOKEN write access to every API scope regardless of what the job actually needs. Paired with a compromise through injection, dangerous triggers or a malicious action, this amplifies impact to full repository control.",
		Remediation: "Declare the narrowest permissions block that lets the job do its work. Prefer `permissions: { contents: read }` at the workflow level and grant additional scopes only on the jobs that truly need them.",
		DocURL:      docsBaseURL + string(CodeExcessivePermissions),
		ControlName: "workflowMustNotGrantPermissionsWriteAll",
		Role:        RolePrivilege,
	},
	// Package manager controls (10xx: mise). Role: hygiene. The tools
	// are installed by the pipeline, but a version or a download that is
	// not pinned is a supply-chain weakness, not an attack path a finding
	// can anchor.
	CodeMiseLockfileMissing: {
		Code:        CodeMiseLockfileMissing,
		Severity:    SeverityHigh,
		Title:       "mise: tools are declared and the lockfile is not committed",
		Description: "A mise config file declares tools in `[tools]`, but the lockfile mise writes them to (`mise.lock`, or `mise.<env>.lock` for `mise.<env>.toml`) is not committed. Without it, every `mise install` resolves versions and download URLs at install time, so CI can install a different build than the one that was reviewed, and nothing checks the downloaded bytes against a recorded checksum.",
		Remediation: "Turn lockfiles on with `[settings] lockfile = true` in the config, run `mise lock`, and commit the lockfile. Install in CI with `mise install --locked` (or `jdx/mise-action`, which adds it when a lockfile exists).",
		DocURL:      docsBaseURL + string(CodeMiseLockfileMissing),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseLockfileDisabled: {
		Code:        CodeMiseLockfileDisabled,
		Severity:    SeverityHigh,
		Title:       "mise: lockfiles are turned off",
		Description: "A mise config sets `[settings] lockfile = false`. mise then never reads or writes a lockfile for the project, so tool versions and downloads are resolved at install time on every machine and in CI.",
		Remediation: "Remove `lockfile = false` (or set it to `true`), run `mise lock`, and commit the lockfile.",
		DocURL:      docsBaseURL + string(CodeMiseLockfileDisabled),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseToolNotLocked: {
		Code:        CodeMiseToolNotLocked,
		Severity:    SeverityHigh,
		Title:       "mise: a tool is not locked",
		Description: "A tool request in a mise config has no entry in the lockfile whose `specifiers` contain that request: the lockfile is stale or incomplete, so mise resolves the tool at install time. The same finding is raised when Plumber cannot read the request statically (a template value) or when the lockfile uses format 0, which records no `specifiers`: Plumber cannot prove the tool is locked, so it does not pass it.",
		Remediation: "Run `mise lock` and commit the updated lockfile. For a format 0 lockfile, run `mise lock --upgrade` to move it to the current format. Replace a templated version with a literal one, or list the tool in `exemptPackages` if the exception is intentional.",
		DocURL:      docsBaseURL + string(CodeMiseToolNotLocked),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseChecksumMissing: {
		Code:        CodeMiseChecksumMissing,
		Severity:    SeverityHigh,
		Title:       "mise: a tool is locked without a checksum",
		Description: "A platform entry of `mise.lock` records a download URL but no `checksum`. mise then cannot verify that the bytes it downloads are the ones that were locked, so a release asset replaced upstream (a re-published GitHub release, a compromised mirror) is installed without notice.",
		Remediation: "Run `mise lock` so mise records the checksum, and prefer a backend that publishes checksums (aqua, core tools). If the source publishes none, list the tool in `exemptPackages` once you have reviewed it.",
		DocURL:      docsBaseURL + string(CodeMiseChecksumMissing),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseProvenanceUntrusted: {
		Code:        CodeMiseProvenanceUntrusted,
		Severity:    SeverityMedium,
		Title:       "mise: a tool is locked with an untrusted provenance",
		Description: "A platform entry of `mise.lock` records a provenance of a kind that is not in `trustedProvenance`. mise verifies a download against the provenance its lockfile records, so a kind you do not trust is the only proof of who built the tool.",
		Remediation: "Lock the tool from a source that publishes a trusted provenance (`mise lock` records it), add the kind to `trustedProvenance` once you have reviewed it, or list the tool in `exemptPackages`.",
		DocURL:      docsBaseURL + string(CodeMiseProvenanceUntrusted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseProvenanceMissing: {
		Code:        CodeMiseProvenanceMissing,
		Severity:    SeverityMedium,
		Title:       "mise: a tool is locked without a provenance",
		Description: "A download locked in `mise.lock` comes from a backend listed in `requireProvenance`, but its platform entry records no `provenance` (SLSA, cosign, minisign or GitHub attestations). The checksum only proves the bytes did not change after locking; provenance proves who built them.",
		Remediation: "Run `mise lock` with a mise version that records provenance, use a source that publishes it, or remove the backend from `requireProvenance`.",
		DocURL:      docsBaseURL + string(CodeMiseProvenanceMissing),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMisePlatformNotLocked: {
		Code:        CodeMisePlatformNotLocked,
		Severity:    SeverityLow,
		Title:       "mise: a required platform is not locked",
		Description: "A tool that locks per-platform downloads has no entry for a platform listed in `requiredPlatforms`. CI or developers on that platform resolve the download at install time, outside the lockfile.",
		Remediation: "Run `mise lock --platform <platform>` for the missing platforms (or set `lockfile_platforms`) and commit the lockfile.",
		DocURL:      docsBaseURL + string(CodeMisePlatformNotLocked),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseLockfileOutdatedFormat: {
		Code:        CodeMiseLockfileOutdatedFormat,
		Severity:    SeverityLow,
		Title:       "mise: the lockfile format is older than the minimum",
		Description: "The lockfile's `lockfile_version` is older than `minimumLockfileVersion`. Older formats record less: format 0 has no `specifiers`, so it cannot prove which request a locked version belongs to.",
		Remediation: "Run `mise lock --upgrade` to move the lockfile to the current format, and commit it.",
		DocURL:      docsBaseURL + string(CodeMiseLockfileOutdatedFormat),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseToolVersionsUnlocked: {
		Code:        CodeMiseToolVersionsUnlocked,
		Severity:    SeverityMedium,
		Title:       "mise: a tool is declared in asdf's .tool-versions",
		Description: "A tool is declared in a `.tool-versions` file and in no mise config of the same directory. mise reads `.tool-versions` but never locks it, so the tool's version and download are resolved at install time.",
		Remediation: "Move the tool to the `[tools]` table of `mise.toml`, run `mise lock`, and commit the lockfile.",
		DocURL:      docsBaseURL + string(CodeMiseToolVersionsUnlocked),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseDownloadNotLocked: {
		Code:        CodeMiseDownloadNotLocked,
		Severity:    SeverityHigh,
		Title:       "mise: a tool is locked without a download URL or checksum",
		Description: "A lock entry in `mise.lock` records nothing mise can verify a download against: a tool from a backend that downloads a per-platform binary (aqua, github, gitlab, ubi, http) is locked with no platform table, or a platform table has neither `url` nor `checksum`. mise then resolves and downloads the binary at install time with no checksum to check it against.",
		Remediation: "Run `mise lock --platform <platforms>` so mise records the URL and checksum of each platform, and commit the lockfile. List the tool in `exemptPackages` if its source publishes no downloadable asset you can lock.",
		DocURL:      docsBaseURL + string(CodeMiseDownloadNotLocked),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseLocalConfigCommitted: {
		Code:        CodeMiseLocalConfigCommitted,
		Severity:    SeverityHigh,
		Title:       "mise: a local config is committed",
		Description: "A mise local config (`mise.local.toml`, `mise.<env>.local.toml`, `config.local.toml` or a `conf.d/*.local.toml` fragment) is committed to the repository. mise loads it on every clone, CI included, so its tools, settings and environment apply to everyone. A local config is meant for one machine and must not be committed (https://mise.jdx.dev/glossary.html#mise-local-toml), and a reviewer reading `mise.toml` does not see what it adds.",
		Remediation: "Move what CI needs into `mise.toml` and lock it with `mise lock`, delete the local config from the repository (`git rm --cached`), and add `*.local.toml` to `.gitignore`.",
		DocURL:      docsBaseURL + string(CodeMiseLocalConfigCommitted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseLockfile,
		Role:        RoleHygiene,
	},
	CodeMiseMissing: {
		Code:        CodeMiseMissing,
		Severity:    SeverityMedium,
		Title:       "mise: the repository has no mise config",
		Description: "`mise.required` is set, and the repository commits no mise config outside `exemptPaths` (a `.tool-versions` file alone does not count). The tools CI installs are then not declared, locked or checked with mise.",
		Remediation: "Declare the tools CI uses in a `mise.toml`, run `mise lock`, and commit both files. Remove `required` if this repository does not use mise.",
		DocURL:      docsBaseURL + string(CodeMiseMissing),
		ControlName: "mise-en-place",
		Subject:     SubjectMisePresence,
		Role:        RoleHygiene,
	},
	CodeMiseVersionForbidden: {
		Code:        CodeMiseVersionForbidden,
		Severity:    SeverityHigh,
		Title:       "mise: a tool uses a forbidden version",
		Description: "A tool request in a mise config matches a pattern of `forbiddenVersions` (`latest`, `lts`, `stable`, `nightly`, `prefix:`, `system`, ...). The lockfile may still pin a version, but the next `mise lock --bump`, `mise upgrade` or regenerated lockfile moves it with no change in the config, so the version is never reviewed where people review it.",
		Remediation: "Write an exact version in the config (`terraform = \"1.9.8\"`), run `mise lock`, and commit both files, or list the tool in `exemptPackages` if the exception is intentional.",
		DocURL:      docsBaseURL + string(CodeMiseVersionForbidden),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseVersions,
		Role:        RoleHygiene,
	},
	CodeMiseVersionUnreadable: {
		Code:        CodeMiseVersionUnreadable,
		Severity:    SeverityHigh,
		Title:       "mise: a tool version cannot be read statically",
		Description: "A tool request in a mise config is a template (`{{ env.NODE_VERSION }}`), is empty, or is not a quoted string (`node = 24`, which mise rejects). Plumber reads files and never runs mise, so it cannot tell which version is requested or check it against `forbiddenVersions`: it reports the request instead of passing it.",
		Remediation: "Write the version as a quoted literal (`node = \"24.11.1\"`), run `mise lock`, and commit both files. List the tool in `exemptPackages` if the version has to come from the environment.",
		DocURL:      docsBaseURL + string(CodeMiseVersionUnreadable),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseVersions,
		Role:        RoleHygiene,
	},
	CodeMiseToolUntrusted: {
		Code:        CodeMiseToolUntrusted,
		Severity:    SeverityHigh,
		Title:       "mise: a tool is not trusted",
		Description: "A tool in a mise config matches no pattern of `trustedTools`. The pattern is matched against the tool's full mise name: its key when it names a backend (`aqua:jqlang/jq`, `github:org/repo`), or the backend its `mise.lock` entry records for a shorthand (`terraform`). The backend decides where mise downloads the tool from and how it verifies it. A shorthand with no lock entry can't be traced to a backend, so it is reported too.",
		Remediation: "Install the tool from a trusted backend (for example `aqua:` or a core tool), add it to `trustedTools` once you have reviewed it, or list it in `exemptPackages`.",
		DocURL:      docsBaseURL + string(CodeMiseToolUntrusted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseSources,
		Role:        RoleHygiene,
	},
	CodeMiseRegistryUntrusted: {
		Code:        CodeMiseRegistryUntrusted,
		Severity:    SeverityHigh,
		Title:       "mise: a locked download URL is not a trusted registry",
		Description: "A platform entry of `mise.lock` records a download `url` that matches no pattern of `trustedRegistries`. That is the URL `mise install --locked` downloads, so a change to `mise.lock` alone can point a trusted tool at any host. Checked only when `trustedRegistries` is set.",
		Remediation: "Run `mise lock` from a trusted source so the lockfile records its URL, or add the registry to `trustedRegistries` once you operate or trust it.",
		DocURL:      docsBaseURL + string(CodeMiseRegistryUntrusted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseSources,
		Role:        RoleHygiene,
	},
	CodeMiseReplacementUntrusted: {
		Code:        CodeMiseReplacementUntrusted,
		Severity:    SeverityHigh,
		Title:       "mise: a URL replacement is not trusted",
		Description: "A mise config sets `[settings] url_replacements`, and a replacement URL matches no pattern of `trustedReplacement`. mise sends the download to the replacement first, while `mise.lock` keeps the original URL, so the lockfile alone does not show where tools come from.",
		Remediation: "Remove the replacement, or add its URL to `trustedReplacement` once you operate or trust the host.",
		DocURL:      docsBaseURL + string(CodeMiseReplacementUntrusted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseSources,
		Role:        RoleHygiene,
	},
	CodeMiseOptionUntrusted: {
		Code:        CodeMiseOptionUntrusted,
		Severity:    SeverityMedium,
		Title:       "mise: a tool option sets an untrusted URL",
		Description: "A trusted tool sets an option that changes where it is downloaded from, to a URL that matches no pattern of `trustedOptions`: `api_url` (a GitHub or GitLab server), `url` or `platforms.<platform>.url` (the asset itself), or a pip index (`registry_url`, `indexes`, `pipx_args`, `uvx_args`, `install_env`).",
		Remediation: "Remove the option so the backend fetches from its own source, add the URL to `trustedOptions` if you operate it (a GitHub Enterprise server, an internal mirror), or list the tool in `exemptPackages` once reviewed.",
		DocURL:      docsBaseURL + string(CodeMiseOptionUntrusted),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseSources,
		Role:        RoleHygiene,
	},
	CodeMiseTasksMissing: {
		Code:        CodeMiseTasksMissing,
		Severity:    SeverityMedium,
		Title:       "mise: a project misses required tasks",
		Description: "A mise project (a directory holding a mise config) does not declare the tasks `mise.tasks.required` asks for. When CI runs `mise run <task>`, the tasks the organization expects (lint, test, a security scan) are the steps that actually run, so a project without them skips those steps. Tasks count from `[tasks]` tables, TOML task files, executable files of the task directories, and parent directories, as `mise run` sees them. Tasks from a remote (`git::`, `oci::`, `zip::`) or templated include are not read, so they never satisfy the requirement.",
		Remediation: "Declare the missing tasks in the project's `mise.toml` (`[tasks.lint]`) or as executable files in `mise-tasks/`, or list the project's path in `exemptPaths` if it is not meant to run them.",
		DocURL:      docsBaseURL + string(CodeMiseTasksMissing),
		ControlName: "mise-en-place",
		Subject:     SubjectMiseTasks,
		Role:        RoleHygiene,
	},
}

// NestedRemediationApplies says whether a finding reached through via
// takes its code's nested remediation (spec 2026-10-16 section 6, Task 3
// round ruling L2): only when the outermost reference of the chain is
// remote. Under a composite of the repository (./... or $/...) the user
// owns the file that holds the reference, so the direct remediation
// applies, the message still carrying the chain.
func NestedRemediationApplies(via []string) bool {
	return len(via) > 0 && !strings.HasPrefix(via[0], "./") && !strings.HasPrefix(via[0], "$/")
}

// RemediationFor is the remediation a finding of this code shows: the
// nested variant for a finding pulled in through a container when the
// code has one, the code's own otherwise.
func (i ErrorCodeInfo) RemediationFor(nested bool) string {
	if nested && i.NestedRemediation != "" {
		return i.NestedRemediation
	}
	return i.Remediation
}

// LookupCode returns the ErrorCodeInfo for a given issue code, or nil if not found.
func LookupCode(code ErrorCode) *ErrorCodeInfo {
	info, ok := errorCodeRegistry[code]
	if !ok {
		return nil
	}
	return &info
}

// SeverityForCode returns the documented severity for a code, or medium if unknown.
func SeverityForCode(code ErrorCode) IssueSeverity {
	info := LookupCode(code)
	if info == nil {
		return SeverityMedium
	}
	return info.Severity
}

// AllCodes returns all registered issue codes sorted by code.
func AllCodes() []ErrorCodeInfo {
	codes := make([]ErrorCodeInfo, 0, len(errorCodeRegistry))
	for _, info := range errorCodeRegistry {
		codes = append(codes, info)
	}
	// Sort by code for deterministic output
	for i := 0; i < len(codes); i++ {
		for j := i + 1; j < len(codes); j++ {
			if codes[i].Code > codes[j].Code {
				codes[i], codes[j] = codes[j], codes[i]
			}
		}
	}
	return codes
}

// DocURL returns the documentation URL for a given issue code.
func (c ErrorCode) DocURL() string {
	info := LookupCode(c)
	if info == nil {
		return docsBaseURL
	}
	return info.DocURL
}

// String returns the string representation of an issue code.
func (c ErrorCode) String() string {
	return string(c)
}
