// Package ir defines the provider-agnostic intermediate representation of a
// CI/CD pipeline. Provider collectors produce an *ir.NormalizedPipeline that
// the OPA rule engine consumes regardless of the source.
package ir

import "strings"

// Provider identifies the CI/CD platform that originated a pipeline.
type Provider string

// Supported providers.
const (
	ProviderGitLab Provider = "gitlab"
	ProviderGitHub Provider = "github"
)

// NormalizedPipeline is the provider-agnostic view of a CI/CD pipeline.
// Provider-specific data that does not fit the shared fields lives in Raw.
type NormalizedPipeline struct {
	Provider      Provider `json:"provider"`
	ProjectPath   string   `json:"projectPath,omitempty"`
	DefaultBranch string   `json:"defaultBranch,omitempty"`
	Jobs          []Job    `json:"jobs,omitempty"`
	// HiddenJobs are the GitLab jobs whose name starts with a dot: templates
	// GitLab never runs. A job that extends one carries its resolved content
	// under its own name, in Jobs, so a control about what runs reads Jobs
	// alone. Only a control about what the author wrote (ISSUE-205) reads
	// these too. Always empty on GitHub.
	HiddenJobs []Job             `json:"hiddenJobs,omitempty"`
	Includes   []Include         `json:"includes,omitempty"`
	Branches   []Branch          `json:"branches,omitempty"`
	Dependabot *DependabotConfig `json:"dependabot,omitempty"`

	// TagProtection is the repository's tag protection rules and its
	// existing tag names, read by tagMustBeProtected (ISSUE-510). nil when
	// the collection did not run, so the rule abstains.
	TagProtection *TagProtection `json:"tagProtection,omitempty"`

	// WorkflowStates maps a GitHub Actions workflow file's path, exactly
	// as the workflows listing endpoint returns it (e.g.
	// ".github/workflows/ci.yml", matching Job.OriginFile), to its state
	// ("active", "disabled_manually", "disabled_inactivity",
	// "disabled_fork", "deleted", ...). GitHub only.
	WorkflowStates map[string]string `json:"workflowStates,omitempty"`
	// WorkflowStatesKnown is whether the workflows listing could actually
	// be read (false on a 401/403/404/network failure): WorkflowStates
	// and ActionsDisabled carry no information when this is false.
	WorkflowStatesKnown bool `json:"workflowStatesKnown,omitempty"`
	// ActionsDisabled is true when the repository's GitHub Actions are
	// turned off entirely. Derived, never fetched as its own signal: true
	// only when the listing is known, names at least one workflow, and
	// every one of them is disabled_manually or disabled_inactivity. A
	// known but empty listing is never read as disabled: the workflows
	// endpoint only lists workflows registered on the default branch, so
	// a workflow added on a feature branch would otherwise read as
	// Actions being off. For the same reason MarkInert applies it only
	// to a job whose workflow the listing names: one absent from it
	// keeps running.
	ActionsDisabled bool `json:"actionsDisabled,omitempty"`

	// DefaultTokenWrite is whether the repository's actual default
	// GITHUB_TOKEN (the token a job with no permissions block at all,
	// its own or its workflow's, runs with) can write: "true" or
	// "false" once FetchGitHubDefaultTokenWrite read it from a run's
	// own "GITHUB_TOKEN Permissions" log block, "true" when a
	// github-actions[bot] release or default-branch commit proved it
	// instead. Omitted (absent means unknown) when neither route could
	// decide it. GitHub only.
	DefaultTokenWrite string `json:"defaultTokenWrite,omitempty"`
	// DefaultTokenSource is how DefaultTokenWrite was decided: "log"
	// (the run's own permissions log block) or "effect" (a
	// github-actions[bot] release or default-branch commit). Omitted
	// (absent means unknown) when DefaultTokenWrite is also absent.
	// GitHub only.
	DefaultTokenSource string `json:"defaultTokenSource,omitempty"`

	// RegistryHost is the container registry host of the scanned GitLab
	// project's instance (e.g. registry.gitlab.com), where GitLab Function
	// OCI references live. It comes from the GitLab API
	// (container_registry_image_prefix) or, when the API reports none, is
	// derived from the configured instance URL — never from a CI/CD
	// variable, which the scanned pipeline itself can redefine. GitLab only.
	RegistryHost string `json:"registryHost,omitempty"`

	// SelfActionMutableExec is set when the scanned repository is itself
	// a GitHub Action (has an action.yml) whose own source fetches and
	// executes mutable remote code at runtime. This is the producer-side
	// counterpart of the per-`uses:` action.metadata.mutableRemoteExec:
	// scanning the action's own repo must flag that the action it
	// publishes is the mutable-remote-exec vector. Nil otherwise.
	SelfActionMutableExec *MutableRemoteExec `json:"selfActionMutableExec,omitempty"`

	// WorkflowFileCount is the number of workflow files the GitHub
	// collector fetched in remote (--github-url) mode. Used by
	// TotalProgressStepsForPipeline to size the progress bar across
	// the listing+fetch+enrichment phases of upstream-fetch scans.
	// Stays zero in local-clone mode (the local scanner reports a
	// single "Scanning" tick rather than per-file).
	WorkflowFileCount int `json:"-"`

	// RemoteRev is the git expression (a commit oid, or the ref as the
	// remote GitHub collector resolved it) the workflows were read at, so
	// every other remote read (the mise files) reads the same commit.
	// Empty in local-clone mode. A collector-side record, never part of
	// the OPA evaluation input.
	RemoteRev string `json:"-"`

	// MiseNotRead says why the mise files of a remote repository were not
	// read (too large to read remotely). Mise stays nil and mise-en-place
	// is reported not evaluated, the run degraded. A collector-side
	// record, never part of the OPA evaluation input.
	MiseNotRead string `json:"-"`

	// CapabilitiesAnnotated is true once capability.Annotate set every
	// job's Capabilities and BillCapabilities, so a later call (a
	// per-policy evaluation, the bill) neither recognizes nor warns about
	// the list again.
	CapabilitiesAnnotated bool `json:"-"`
	// BillCapabilities are the capability entries of the bill
	// (capability.Bill): recognized with the fields the platform accepts
	// in a bill only, sorted by job then name. Never part of the rules'
	// input.
	BillCapabilities []JobCapability `json:"-"`
	// DeclaredCapabilities are the names of the run's effective capability
	// list (capability.Annotate), so a control scoped to a capability can
	// tell a name no job carries from a name nothing declares.
	DeclaredCapabilities []string `json:"-"`

	// AnalyzedWorkflows are the GitHub workflow files this scan read, each
	// with its repo-relative path and content (#443). Carried json:"-" like
	// WorkflowFileCount above: a collector-side record for the JSON report,
	// never part of the OPA evaluation input. Empty on the GitLab path.
	AnalyzedWorkflows []AnalyzedWorkflow `json:"-"`

	// InvalidWorkflows are the GitHub workflow files this scan fetched but
	// could not parse as a workflow (YAML the parser refuses: an undefined
	// anchor, a tab-indented block, a duplicate key). GitHub refuses to run
	// such a file, so it holds no job; it is reported as a finding of its
	// own (ISSUE-423), never as a collection failure. Path is the file's
	// repository-relative path (".github/workflows/x.yml") in both scan
	// modes, Error the parser's message.
	InvalidWorkflows []InvalidWorkflow `json:"invalidWorkflows,omitempty"`

	// GlobalVariables are pipeline-level variables declared at the top
	// of the source (e.g. `variables:` block at the root of
	// .gitlab-ci.yml). Includes the merge with upstream component /
	// template defaults — convenient for "what will actually be set at
	// runtime" checks (CI_DEBUG_TRACE leaking secrets, insecure
	// DOCKER_TLS_CERTDIR …).
	GlobalVariables map[string]string `json:"globalVariables,omitempty"`

	// LocalGlobalVariables are the pipeline-level variables the user
	// wrote directly at the root of their CI file, before any merge
	// with included templates or components. Empty when the user did
	// not declare a `variables:` block at the root. Used by policies
	// that must distinguish "user-authored override" from "shipped by
	// upstream template" — notably ISSUE-205 (variable-override).
	// Mirrors the raw-conf scan in
	// controlGitlabPipelineJobVariablesOverride.go.
	LocalGlobalVariables map[string]string `json:"localGlobalVariables,omitempty"`

	// RenovateConfigPath is the file path where a Renovate config was
	// discovered (`renovate.json`, `.renovaterc`, `renovate.json5`,
	// …). Empty when no Renovate config is present.
	RenovateConfigPath string `json:"renovateConfigPath,omitempty"`

	// WorkflowLockfilePath is ".github/workflows/actions.lock" when the
	// analyzed branch commits a GitHub workflow dependency lockfile (a
	// regular file, not a directory or symlink), empty otherwise, whether
	// or not Plumber could read it (#542).
	WorkflowLockfilePath string `json:"workflowLockfilePath,omitempty"`

	// WorkflowLockfile is the content of WorkflowLockfilePath, nil when the
	// branch has none or Plumber could not read it (a parse error, an
	// unknown version): then no step counts as locked (#658).
	WorkflowLockfile *WorkflowLockfile `json:"workflowLockfile,omitempty"`

	// SecurityPolicyPath is the path of the repository's SECURITY.md
	// (root, .github/, or docs/). Empty when the file is absent.
	SecurityPolicyPath string `json:"securityPolicyPath,omitempty"`

	// MRApprovalRules are the project's merge-request approval rules
	// (GitLab: Settings > Merge requests > Approval rules), each with the
	// number of approvals it requires and its protected-branch coverage.
	// Projected from the same protection collection as Branches; empty on
	// providers without approval rules. Read by the
	// mergeRequestApprovalRulesMust* controls (ISSUE-502/504).
	MRApprovalRules []MRApprovalRule `json:"mrApprovalRules,omitempty"`

	// MRApprovalRulesKnown is true when the approval-rules listing was
	// fetched authoritatively (an empty MRApprovalRules then means "no
	// rules", a real state the rules reason about). It is false when the
	// listing could not be read — a 401/403 on the approvals API (commonly
	// a non-premium GitLab, or a token without scope) — so a control keyed
	// on these rules reports not-evaluable rather than a false pass.
	// Mirrors Branch.ProtectionDetailsKnown.
	MRApprovalRulesKnown bool `json:"mrApprovalRulesKnown,omitempty"`

	// Environments are the repository's deployment environments (GitHub:
	// Settings > Environments) and the reviewer rules each one carries.
	// GitHub only; empty on GitLab.
	Environments []Environment `json:"environments,omitempty"`

	// EnvironmentsKnown is true when Environments was fetched
	// authoritatively (an empty Environments then means "no
	// environments", a real state the situation facts reason about). It
	// is false when the listing could not be read (a 401/403 on the
	// environments API, a 404, or a network failure), so a job's
	// environment reviewer fact stays unknown rather than a false "no
	// reviewers". Mirrors MRApprovalRulesKnown.
	EnvironmentsKnown bool `json:"environmentsKnown,omitempty"`

	// ActionsPolicies are the GitHub Actions policies that apply to the
	// repository (its own and inherited ones). GitHub only; empty on
	// GitLab.
	ActionsPolicies []ActionsPolicy `json:"actionsPolicies,omitempty"`

	// ActionsPoliciesKnown is true when ActionsPolicies was fetched
	// authoritatively (an empty list then means "no policy"). It is false
	// when the listing could not be read (401/403/404 or a network
	// failure).
	ActionsPoliciesKnown bool `json:"actionsPoliciesKnown,omitempty"`

	// ActionsPoliciesChecked is true when the policies lane ran, false
	// when it was skipped (PLUMBER_DISABLE_GITHUB_API).
	ActionsPoliciesChecked bool `json:"actionsPoliciesChecked,omitempty"`

	// SettingsVariables are the project's CI/CD settings variables
	// (GitLab: Settings > CI/CD > Variables), each with its security
	// flags — NOT the CI file's `variables:` block (that lives in
	// GlobalVariables / job Variables). The value is deliberately never
	// projected, per the #370 variable-sensitivity tiers, so a scan
	// report never carries secret material. Empty on providers without
	// settings variables.
	SettingsVariables []SettingsVariable `json:"settingsVariables,omitempty"`

	// SettingsVariablesKnown is true when the settings-variable listing
	// was fetched authoritatively (an empty SettingsVariables then means
	// "no variables", a pass). It is false when the listing could not be
	// read — a 401/403 on the settings API, or a provider that has no
	// such concept — so a control keyed on these variables reports
	// not-evaluable rather than a false pass. Mirrors Branch.
	// ProtectionDetailsKnown.
	SettingsVariablesKnown bool `json:"settingsVariablesKnown,omitempty"`

	// MRApprovalSettings are the project's merge-request approval settings
	// (GitLab: Settings > Merge requests), normalized to positive-security
	// form. nil when the settings could not be read (a 401/403 from a token
	// without scope), so the mergeRequestApprovalSettingsMustBeCompliant
	// control (ISSUE-503) abstains and reports not-evaluable rather than a
	// false pass. Projected from the same protection collection as
	// MRApprovalRules.
	MRApprovalSettings *MRApprovalSettings `json:"mrApprovalSettings,omitempty"`

	// MRSettings are the project's merge-request/merge settings (GitLab:
	// Settings > Merge requests — merge method, squash, merge trains, etc.),
	// carried in raw form so the mergeRequestSettingsMustBeCompliant control
	// (ISSUE-506) can compare each against the configured expectation. nil when
	// the project payload could not be read, so the control abstains and reports
	// not-evaluable rather than a false pass. Projected from the same protection
	// collection as MRApprovalSettings.
	MRSettings *MRSettings `json:"mrSettings,omitempty"`

	// SecurityPolicyProject is the GitLab security policy project linked to this
	// project (Settings > Security & Compliance > Policies), projected from the
	// protection collection. nil when the linkage was not collected (the control
	// is disabled) or could not be read authoritatively, so the
	// projectMustHaveSecurityPolicySource control (ISSUE-601) abstains and
	// reports not-evaluable. Distinct from SecurityPolicyPath above, which is the
	// repository's SECURITY.md file (a GitHub-oriented, unrelated control).
	SecurityPolicyProject *SecurityPolicyProjectState `json:"securityPolicyProject,omitempty"`

	// ProjectMembers are the project's member counts per role, projected from
	// the members collection (GitLab: GET /projects/:id/members/all, everyone
	// with effective access, access-token bots excluded). Provider-neutral on
	// purpose: a GitHub collaborators lane can fill the same counts later. nil
	// when the counts were not collected. Read by the
	// numberOfProjectMembersMustRespectQuota control (ISSUE-507).
	ProjectMembers *MemberCounts `json:"projectMembers,omitempty"`

	// ProjectMembersKnown is true when the member listing was read
	// authoritatively (a zero count then means "nobody holds that role", a
	// real state the rule reasons about). False when the listing could not be
	// read (a 403/404, a page cap exceeded, a degraded snapshot lane), so the
	// control reports not-evaluable rather than a false verdict. Mirrors
	// MRApprovalRulesKnown.
	ProjectMembersKnown bool `json:"projectMembersKnown,omitempty"`

	// Dockerfiles lists every Dockerfile the collector scanned at the
	// repo root and under common build directories, with each FROM
	// base-image extracted so policies can check pinning state.
	Dockerfiles []Dockerfile `json:"dockerfiles,omitempty"`

	// Mise is what the mise collector (packagemanager/mise) read from the
	// local checkout: every committed mise config, its lockfile and the
	// tools declared only in .tool-versions. nil when the collector did not
	// run (no local checkout), so mise-en-place reports
	// not evaluated instead of passing.
	Mise *MiseScan `json:"mise,omitempty"`

	// AdvisoryWarnings collects one human-readable line per action whose
	// known-CVE check could not be completed because the pinned commit
	// could not be resolved to a version (the action repo's tag list was
	// unavailable — org IP allow list, rate limit, network). The renderer
	// and the JSON/SARIF/GLSAST writers surface these as "could not
	// verify" warnings so a degraded check is visible instead of silently
	// passing. Empty when every action resolved or no action was degraded.
	AdvisoryWarnings []string `json:"advisoryWarnings,omitempty"`

	// UnexpandedActions lists what the nested actions resolution could not
	// expand, NestedBudgetExceeded says the container budget was passed (R3)
	// and NestedUnresolvedCause why the closure could not be resolved at all
	// (R6), "" when it was (spec 2026-10-16 section 7). Never in the Rego input.
	// The cause is decided by the run's first remote read only, so the two
	// cannot both be set; if they ever are, the overflow wins and the run
	// degrades (coordinator ruling L7, applied by the control package).
	UnexpandedActions     []UnexpandedAction `json:"-"`
	NestedBudgetExceeded  bool               `json:"-"`
	NestedUnresolvedCause string             `json:"-"`
	// NestedEntriesOverflow counts the budget references of the list that
	// the per-job entry bound left unexpanded, the others being past the
	// container budget (NestedBudgetExceeded covers both).
	NestedEntriesOverflow int `json:"-"`
	// NestedJobsOverflow counts the budget references of the list that the
	// run-wide cap on appended nested jobs left unexpanded: the calls of a
	// reusable workflow of another repository past the cap.
	NestedJobsOverflow int `json:"-"`

	Raw map[string]any `json:"raw,omitempty"`

	// Visibility is the repository's exposure as the provider reports it:
	// VisibilityPublic, VisibilityPrivate or VisibilityUnknown. The situation
	// facts weigh contributor entries by it; unknown is treated as public.
	Visibility string `json:"visibility,omitempty"`
}

// SecurityPolicyProjectState is the GitLab security policy project linkage
// projected onto the IR. Known is true when the linkage was read
// authoritatively; a Known projection with LinkedProjectID == 0 means no policy
// project is linked. When Known is false the rule abstains (not-evaluable).
type SecurityPolicyProjectState struct {
	// Known is true when the linkage was read authoritatively.
	Known bool `json:"known"`
	// LinkedProjectID is the numeric ID of the linked security policy project,
	// or 0 when none is linked.
	LinkedProjectID int `json:"linkedProjectId"`
	// LinkedProjectPath is the full path of the linked security policy project,
	// or "" when none is linked.
	LinkedProjectPath string `json:"linkedProjectPath"`
}

// Dockerfile captures the result of parsing a single Dockerfile's
// FROM directives for supply-chain auditing.
type Dockerfile struct {
	Path  string           `json:"path"`
	Bases []DockerfileBase `json:"bases,omitempty"`
}

// DockerfileBase is one FROM line. PinnedByDigest is true when the
// base image is referenced via `image@sha256:...` (immutable);
// otherwise the tag (or default-tag) form lets the registry serve a
// different layer for the same name.
type DockerfileBase struct {
	Image          string `json:"image"`
	Line           int    `json:"line"`
	PinnedByDigest bool   `json:"pinnedByDigest,omitempty"`
}

// DependabotConfig captures the bits of .github/dependabot.yml that
// feed the dependabot-* policies. Populated by the GitHub collector
// when the file exists; nil otherwise.
type DependabotConfig struct {
	Path                   string   `json:"path"`
	InsecureExecEcosystems []string `json:"insecureExecEcosystems,omitempty"`
	// MissingCooldownEcosystems lists ecosystems in the config that
	// have no `cooldown:` block. A cooldown window gives security
	// advisory pipelines time to flag a bad release before
	// Dependabot's PR automation picks it up.
	MissingCooldownEcosystems []string `json:"missingCooldownEcosystems,omitempty"`
}

// Job is a single pipeline unit of work.
type Job struct {
	Name  string `json:"name"`
	Image *Image `json:"image,omitempty"`
	// MatrixCombinations is the combinations the job's `strategy.matrix` runs,
	// each as its keys' literal values, kept by the collector to resolve
	// a reusable workflow call's inputs built from them; never part of
	// the evaluation input.
	MatrixCombinations []map[string]string `json:"-"`
	// ImageRef is the container reference as written, kept by the
	// collector to resolve a reference built from a reusable workflow's
	// inputs against each caller; never part of the evaluation input.
	ImageRef string  `json:"-"`
	Services []Image `json:"services,omitempty"`
	// MatrixImages are the images Image resolves to when its reference is
	// built from `${{ matrix.X }}` values the job's matrix lists as
	// literals (GitHub `strategy.matrix`): one per value, sorted. The
	// image policies judge these instead of the reference as written.
	// Empty when the reference holds no matrix value, holds another
	// expression, or the matrix is computed at run time.
	MatrixImages []Image `json:"matrixImages,omitempty"`
	// StepImages are the images the job's own `uses: docker://` steps run
	// (GitHub), in step order. The image policies judge them alongside the
	// container image. A docker:// step a composite action pulls in is not
	// listed. Empty when the job writes no docker:// step.
	StepImages []Image `json:"stepImages,omitempty"`
	// Tags are the job's runner tags (GitLab's `tags:` keyword): its own,
	// else the ones under `default:` unless its `inherit:` turns them off.
	// GitLab's merged configuration leaves `default:` where it was written,
	// so the collector applies it (see jobTags). Sorted and de-duplicated,
	// so the order never depends on how the pipeline was authored. Empty
	// for a job that names no tag, which is the honest answer: the job runs
	// on whichever runner the instance picks, and no tag is claimed for it.
	Tags []string `json:"tags,omitempty"`
	// Keywords are the names of the keywords of a GitLab job's own block
	// (`secrets`, `id_tokens`, `tags`), sorted; one inherited from
	// `default:` is not listed, since it reaches every job. The
	// gitlab_keywords capability recognizer reads them. Empty on GitHub.
	Keywords []string `json:"keywords,omitempty"`
	// Capabilities are what the run's capability list recognizes in the job
	// (capability.Annotate), set before the controls run so a rule can
	// scope itself to "jobs that read secrets". Empty when none matches.
	Capabilities []Capability `json:"capabilities,omitempty"`
	// EnvValues are every value of the workflow's, the job's, its
	// container's, its services' and each step's `env:` blocks (GitHub),
	// in that order, before a later block
	// overwrites a name in Variables: the github_expressions capability
	// recognizer reads them, so a secret one step reads under a name
	// another step reuses is still seen. A collector-side record, never
	// part of the rules' input.
	EnvValues []string `json:"-"`
	// ServicePasswords are the `credentials.password` values of a GitHub
	// job's `services:`, services sorted by name: the github_expressions
	// capability recognizer reads them. The GitHub collector does not
	// read services into Services, so they are kept here. A
	// collector-side record, never part of the rules' input.
	ServicePasswords []string `json:"-"`
	Scripts          []string `json:"scripts,omitempty"`
	// ScriptBlocks names the source block ("before_script", "script",
	// "after_script") for each entry of Scripts, in the same order.
	// Lets script-scanning policies surface where the offending line
	// lives so legacy consumers (the Rego-port issue payload) can
	// echo the v0.2.x scriptBlock attribute. Empty when the collector
	// did not track origins (older fixtures).
	ScriptBlocks []string `json:"scriptBlocks,omitempty"`
	// ScriptIfs carries each Scripts entry's step-level `if:` expression
	// (GitHub Actions), in the same order as Scripts, "" for a step that
	// declared none. Set only when at least one run step in the job is
	// conditional, so the field stays absent in the common unconditional
	// case. Read by the situation facts alongside the job's texts.
	ScriptIfs []string `json:"scriptIfs,omitempty"`
	// ScriptLines carries, for each Scripts entry in the same order, the
	// 1-based source line of every line of that script as split on "\n",
	// so a rule that fires on line li of script j reports
	// scriptLines[j][li]. The collector owns the mapping: a literal block
	// maps line for line, a scalar whose lines fold or join reports its
	// start line for every line. Nil when the collector cannot pair the
	// scripts with their source (rules then fall back to the job line).
	ScriptLines [][]int `json:"scriptLines,omitempty"`
	// VariableLines is the source line of the key that sets each
	// variable's effective value (GitHub: the winning env: entry, step
	// over job over workflow). Absent for a variable whose line is unknown.
	VariableLines map[string]int `json:"variableLines,omitempty"`
	// KeyLines is the source line of each job-level key, by key name as
	// written (GitHub: permissions, secrets, uses, continue-on-error, ...).
	// permissions holds the workflow-level key's line when the job
	// inherits it. Lets a job-level finding point at the key it is about
	// rather than at the job header.
	KeyLines     map[string]int    `json:"keyLines,omitempty"`
	AllowFailure bool              `json:"allowFailure,omitempty"`
	When         string            `json:"when,omitempty"`
	Variables    map[string]string `json:"variables,omitempty"`
	// LocalVariables is the raw `variables:` map authored by the
	// project itself (root .gitlab-ci.yml or workflow file), before any
	// merge with upstream component/template definitions. Empty when
	// the user did not declare a `variables:` block on this job —
	// distinguishing "user wrote SAST_DISABLED here" from "upstream
	// template ships SAST_DISABLED". Variable-override policies must
	// read this field, never the merged Variables, to avoid punishing
	// projects for variables their upstream catalogs already set.
	LocalVariables map[string]string `json:"localVariables,omitempty"`
	// Rules captures the job's `rules:` block (GitLab CI). Each entry
	// is a {if, when, allow_failure, exists, changes, …} map; rules
	// such as `- when: never` neutralise the job at runtime even when
	// the job is otherwise correctly configured. Policies that care
	// about effective execution (security-job weakening) read this
	// list and reject any rule whose terminal `when` would prevent
	// the job from running.
	Rules []map[string]any `json:"rules,omitempty"`
	// Only and Except capture GitLab's legacy `only:`/`except:` keywords,
	// string refs only (branches, tags, merge_requests, schedules, …).
	// The map form (`only: {refs: [...]}`) flattens to its `refs` list;
	// the `variables`/`changes` conditions of that map form are dropped,
	// since they cannot be decided statically. A job with a `rules:`
	// block never has these: GitLab treats `rules` and `only`/`except`
	// as mutually exclusive.
	Only       []string `json:"only,omitempty"`
	Except     []string `json:"except,omitempty"`
	OriginFile string   `json:"originFile,omitempty"`
	OriginLine int      `json:"originLine,omitempty"`
	OriginKind string   `json:"originKind,omitempty"`
	// OriginInclude is the Source (or Path when Source is empty) of the include that defined
	// this job, empty for a job the project's own CI file defines. It names the include's
	// identity where OriginKind names only its type; the pipeline capabilities' include
	// evidence matches it against the recognizers' include names.
	OriginInclude string `json:"originInclude,omitempty"`
	// Functions lists this job's `run:`-step function references
	// (docs.gitlab.com/ci/functions, GitLab CI only). Kind classifies
	// the reference form so policies can skip same-repo file
	// references (no supply-chain concern) and flag deprecated forms
	// independently of trust.
	Functions []Function `json:"functions,omitempty"`
	// Overridden is true when the job inherits from an upstream
	// component or template but the project locally redefined some of
	// its keys, on the job itself or, for `rules`, on a hidden template
	// it extends. Lets policies distinguish "user-authored override" from
	// "vanilla upstream definition" — the rules-redefinition guard in
	// security_jobs_weakened depends on this signal.
	Overridden bool `json:"overridden,omitempty"`
	// OverriddenKeys lists the specific job-level keys the project
	// redefined when overriding an upstream definition (`rules`,
	// `image`, `when`, …). Empty when the job was not overridden,
	// which lets policies target a particular kind of override
	// (rules redefinition, image substitution, …) without flagging
	// every override globally.
	OverriddenKeys []string `json:"overriddenKeys,omitempty"`

	// Permissions are the job's effective permissions as declared in the
	// source provider. For GitHub Actions this is the job-level block if
	// present, otherwise the inherited workflow-level block. The value may
	// be a string shortcut ("write-all", "read-all") or a map of scope
	// names to access level — policies are expected to handle both.
	Permissions any `json:"permissions,omitempty"`
	// PermissionsInherited is true when Permissions is the workflow-level
	// block, the job declaring none of its own (GitHub). A grant made once
	// for every job tells nothing about what this job does, so the
	// github_permissions capability recognizer reads the job's own block
	// only. Never part of the rules' input.
	PermissionsInherited bool `json:"-"`

	// Triggers are the event names under which the enclosing workflow runs
	// (for GitHub Actions, the `on:` section of the workflow file). The
	// collector propagates them to every job of the workflow. GitLab jobs
	// leave this field empty: the concept maps poorly onto GitLab's
	// `workflow.rules` and `only/except` semantics, and the few rules that
	// care about triggers are GitHub-specific.
	Triggers []string `json:"triggers,omitempty"`
	// BlockedTriggers are the entries of Triggers an Actions policy (or
	// GitHub's default rule) blocks for this job's workflow file. GitHub
	// only; filled by ApplyEventPolicies.
	BlockedTriggers []string `json:"blockedTriggers,omitempty"`
	// UnverifiedTriggers are the entries of Triggers on a public repository
	// whose policies could not be read, so whether they are blocked is not
	// known.
	UnverifiedTriggers []string `json:"unverifiedTriggers,omitempty"`
	// EventPolicyEvidence names what blocks BlockedTriggers: the policy or
	// the GitHub default rule.
	EventPolicyEvidence string `json:"eventPolicyEvidence,omitempty"`
	// WorkflowHasTriggers is true when the enclosing workflow declares an
	// `on:` key naming at least one event, false when `on:` is absent or
	// names none. Set only by the GitHub collector; GitLab jobs leave it
	// at its zero value (false), which is why MarkInert gates its "no
	// trigger" reason on the pipeline's provider rather than on this
	// field alone: a GitLab job with an empty Triggers is the norm, not
	// a job that cannot run.
	WorkflowHasTriggers bool `json:"workflowHasTriggers,omitempty"`
	// TriggerTypes is each event's `on.<event>.types` filter, keyed by
	// event name, as written (GitHub Actions). An event with no types:
	// filter (every type fires), and every event of the string and list
	// forms of on:, has no entry; nil when no event carries one.
	// ClassifyGates reads it to decide which event actions an outsider
	// can produce.
	TriggerTypes map[string][]string `json:"triggerTypes,omitempty"`

	// RunsOn is the job's `runs-on:` literal labels (GitHub Actions): a
	// single string or a list, normalized to one entry per label as
	// written. Empty when the value is a runtime expression or a
	// `group:`/`labels:` object form (see RunsOnExpression) this
	// collector does not model.
	RunsOn []string `json:"runsOn,omitempty"`
	// RunsOnExpression is true when `runs-on:` holds a `${{ ... }}`
	// expression (in the value itself or any list element) or the
	// `group:`/`labels:` object form. MarkInert cannot decide a retired
	// runner label from either, so it sets nothing for the runner on
	// such a job.
	RunsOnExpression bool `json:"runsOnExpression,omitempty"`
	// RunnerLabels are the job's `runs-on:` labels as written (GitHub
	// Actions), each with an expression flag, so a label holding
	// `${{ ... }}` never hides the literal ones next to it. It reads the
	// string, list and `{group, labels}` forms, and splits the on-demand
	// runner string form (`runs-on=${{ github.run_id }}/runner=2cpu`) at
	// each `/` outside an expression when every segment is key=value.
	// RunsOn and RunsOnExpression above keep their meaning for their own
	// readers.
	RunnerLabels []RunnerLabel `json:"runnerLabels,omitempty"`
	// RunnerGroup is the `group:` of the `runs-on:` object form, as
	// written; empty when the job names none.
	RunnerGroup string `json:"runnerGroup,omitempty"`
	// RunnerGroupExpression is true when RunnerGroup holds a `${{ ... }}`
	// expression.
	RunnerGroupExpression bool `json:"runnerGroupExpression,omitempty"`
	// RunnerMatrix is the runner each combination of the job's matrix asks
	// for: on GitHub when its `runs-on:` labels or group read
	// `${{ matrix.KEY }}` (RunnerLabels and RunnerGroup with each value
	// written in), on GitLab when its tags read a `parallel:matrix`
	// variable (Tags with each value written in). Identical combinations are
	// listed once, sorted. A label holding another expression keeps it.
	// Empty when the runner reads no matrix value, or the matrix is computed
	// at run time or runs more combinations than the collector lists; the
	// labels or tags then stand alone.
	RunnerMatrix []RunnerCombination `json:"runnerMatrix,omitempty"`

	// PushBranches, PushBranchesIgnore, PushTags and PushTagsIgnore carry
	// GitHub's `on.push.branches` / `branches-ignore` / `tags` /
	// `tags-ignore` filters (PR #513 review): each entry is a glob pattern
	// exactly as the workflow author wrote it. All four are empty when
	// `push:` carries no filter at all (the bare "push" string or
	// list-element form, or a `push:` entry with none of these four keys),
	// which situation.rego's unprotected_push reads as "every branch",
	// never as "no push trigger at all". PushTagsIgnore on its own (no
	// branches, no branches-ignore) reads the same as PushTags alone: a
	// tag filter with no branch filter at all means the workflow never
	// runs on a branch push. GitLab carries no equivalent: its push
	// surface is read off its rules:/only:/except: keywords instead.
	PushBranches       []string `json:"pushBranches,omitempty"`
	PushBranchesIgnore []string `json:"pushBranchesIgnore,omitempty"`
	PushTags           []string `json:"pushTags,omitempty"`
	PushTagsIgnore     []string `json:"pushTagsIgnore,omitempty"`

	// WorkflowRunWorkflows is the `on.workflow_run.workflows` list of the
	// enclosing GitHub workflow, verbatim: the upstream workflows (by
	// name, or by file path for a workflow with no name) whose runs
	// trigger this one. Empty when the workflow has no workflow_run
	// trigger or names no upstream. GitLab carries no equivalent.
	WorkflowRunWorkflows []string `json:"workflowRunWorkflows,omitempty"`

	// Uses lists every third-party action referenced by the job's steps
	// (for GitHub Actions, `jobs.<name>.steps[].uses` with its
	// accompanying `with:` block). Empty for GitLab jobs, which model
	// external code through `include:` instead (already covered by the
	// pipeline Includes list).
	Uses []Action `json:"uses,omitempty"`

	// ReusableWorkflowUses is the `uses:` declared at the job level (not
	// the step level). Populated only for GitHub Actions jobs that are
	// reusable-workflow calls: `jobs.<name>.uses:
	// owner/repo/.github/workflows/x.yml@ref`. Empty for every other
	// job type.
	ReusableWorkflowUses string `json:"reusableWorkflowUses,omitempty"`

	// ReusableWorkflowMetadata is the GitHub API metadata of
	// ReusableWorkflowUses, resolved like a step's Action.Metadata. Nil
	// when the call is local, enrichment did not run, or nothing was
	// learned. Consumed by the pin-by-SHA control (ISSUE-701) to accept
	// a tag backed by an immutable release.
	ReusableWorkflowMetadata *ActionMetadata `json:"reusableWorkflowMetadata,omitempty"`

	// SecretsInherit is true when a reusable-workflow call forwards
	// every caller-visible secret to the callee via `secrets: inherit`.
	// Only meaningful when ReusableWorkflowUses is set.
	SecretsInherit bool `json:"secretsInherit,omitempty"`

	// ReusableSecrets is a reusable-workflow call's explicit `secrets:`
	// map: the called workflow's secret name to the expression the caller
	// passes (`R2_KEY: ${{ secrets.R2_KEY }}`). ReusableWith is the call's
	// `with:` inputs, as written. Both empty on any other job.
	ReusableSecrets map[string]string `json:"reusableSecrets,omitempty"`
	ReusableWith    map[string]any    `json:"reusableWith,omitempty"`

	// ReusableCallees are, on a job calling a reusable workflow of the
	// repository itself, the jobs of that workflow and of every workflow it
	// calls in turn, sorted: the jobs the call runs.
	ReusableCallees []string `json:"reusableCallees,omitempty"`

	// Callers are, on a job of a reusable workflow of the repository
	// (on: workflow_call), every call that runs it: the calling job, with
	// the token, the events, the secrets and the inputs that call gives
	// it. A called workflow runs under its caller's event with its caller's
	// token, so these, not the job's own workflow, say what it holds. A call
	// from a workflow itself called carries what the top of the chain
	// gives, one entry per chain. Sorted by calling job.
	Callers []ReusableCaller `json:"callers,omitempty"`

	// Nested is true on a job appended from a reusable workflow of another
	// repository, Via the chain of calls that runs it (spec 3.2).
	Nested bool     `json:"nested,omitempty"`
	Via    []string `json:"via,omitempty"`

	// If is the JOB-level `if:` expression (GitHub Actions), verbatim,
	// "" when the job is unconditional. Distinct from Conditions, which
	// flattens the job's and its steps' conditions together for
	// pattern-matching policies; per-trigger resolution (the situation's
	// gated_triggers) needs the job gate alone, because it excludes every
	// step from the events it rules out.
	If string `json:"if,omitempty"`
	// Dead is true when the job-level `if:` is the constant false (`if:
	// false`, `if: ${{ false }}`, `if: 'false'`): the job never runs, so
	// it holds nothing, changes nothing and hands nothing over.
	Dead bool `json:"dead,omitempty"`
	// Inert is why this job can never run, filled by MarkInert: its
	// workflow is disabled, its runner label is retired, it has no
	// trigger, it is a reusable workflow nobody calls, or it is pinned
	// to another repository (see the MarkInert doc comment for the full
	// precedence). Empty for a job that can run. GitHub only; MarkInert
	// is a no-op on GitLab.
	Inert string `json:"inert,omitempty"`
	// Gate is who can make this job run on its privileged triggers, filled
	// by ClassifyGates: the weakest gate across the privileged triggers
	// the job carries (an outsider on one of them makes it an outsider's).
	// Nil for a job with no privileged trigger, and on GitLab.
	Gate *Gate `json:"gate,omitempty"`
	// Conditions collects every `if:` expression attached to the job
	// (job-level + each step's). Kept as raw YAML strings so Rego
	// policies can match them with regular expressions — no attempt
	// at GitHub-expression-language parsing at the collector level.
	Conditions []string `json:"conditions,omitempty"`

	// WorkflowName is the value of the top-level `name:` field of the
	// enclosing workflow. Empty when the workflow has no explicit
	// name (GitHub falls back to the file path in the UI). Propagated
	// to every job of the workflow by the collector.
	WorkflowName string `json:"workflowName,omitempty"`

	// WorkflowHasConcurrency is true when the enclosing workflow
	// declares a top-level `concurrency:` block. Job-level
	// concurrency is tracked separately via JobHasConcurrency.
	WorkflowHasConcurrency bool `json:"workflowHasConcurrency,omitempty"`

	// JobHasConcurrency is true when the job has its own
	// `concurrency:` block, independent of the workflow-level one.
	JobHasConcurrency bool `json:"jobHasConcurrency,omitempty"`

	// CacheMode is the GitHub `cache-mode:` in effect for the job: its
	// own, else its workflow's. Nil when neither declares one, which
	// leaves GitHub's trigger-based default (write on trusted triggers,
	// read on low-trust ones).
	CacheMode *CacheModeDecl `json:"cacheMode,omitempty"`

	// Environment is the `environment:` field declared on the job
	// (GitHub Actions deployment environment gate). Accepts both the
	// `environment: production` shorthand and the long form — the
	// collector keeps only the name. Empty when no environment is set.
	Environment string `json:"environment,omitempty"`

	// Needs lists the Job.Name values this job depends on (GitHub: qualified
	// with the workflow namespace exactly like Name; GitLab: bare job names,
	// as GitLab names them). The path assembler walks it one hop. A GitLab
	// `needs: []` and an absent `needs:` both decode to nil.
	Needs []string `json:"needs,omitempty"`
	// Caches and Artifacts are the structured cache and artifact uses of the
	// job: on GitHub derived from actions/cache* and actions/*-artifact steps,
	// on GitLab from the job's cache:, artifacts: and dependencies: keys.
	Caches    []CacheRef    `json:"caches,omitempty"`
	Artifacts []ArtifactRef `json:"artifacts,omitempty"`
	// ReportTypes are the keys of the job's artifacts.reports map (secret_detection, sast, ...),
	// sorted and deduplicated. The platform's pipeline capabilities read them as evidence that
	// a job runs a scanner; nothing else reads them. Empty when the job declares no report.
	ReportTypes []string `json:"reportTypes,omitempty"`
}

// Environment is a GitHub Actions deployment environment's protection
// rules, as the provider collector reads them from the repository (not
// from the workflow file itself, which only names the environment).
// Known is false when the collector could not read the rule set (no
// access, environment not found, provider error), in which case the
// other fields carry no information and a reader must not treat their
// zero values as "no protection rule".
type Environment struct {
	Name              string `json:"name"`
	Known             bool   `json:"known,omitempty"`
	RequiredReviewers bool   `json:"requiredReviewers,omitempty"`
	Reviewers         int    `json:"reviewers,omitempty"`
	PreventSelfReview bool   `json:"preventSelfReview,omitempty"`
	WaitTimer         int    `json:"waitTimer,omitempty"`
	BranchPolicy      bool   `json:"branchPolicy,omitempty"`
}

// ActionsPolicy is one GitHub Actions policy that applies to the
// repository, as the provider collector reads it (Settings > Actions >
// Policies). Only the restrict_action_events rule is projected:
// HasEventRule is true when the policy carries one, and AllowedEvents is
// then the events it lets run. IncludePaths and ExcludePaths are the
// policy's workflow_path conditions.
type ActionsPolicy struct {
	Name          string   `json:"name"`
	SourceType    string   `json:"sourceType,omitempty"`
	Enforcement   string   `json:"enforcement,omitempty"`
	IncludePaths  []string `json:"includePaths,omitempty"`
	ExcludePaths  []string `json:"excludePaths,omitempty"`
	AllowedEvents []string `json:"allowedEvents,omitempty"`
	HasEventRule  bool     `json:"hasEventRule,omitempty"`
}

// Capability is one capability a job carries: the declared name
// (`secrets_access`), the tool that revealed it (the recognizer's tool, else
// the pattern that matched) and the evidence (the recognizer field that
// matched, `github_actions`).
type Capability struct {
	Name     string `json:"name"`
	Tool     string `json:"tool"`
	Evidence string `json:"evidence"`
}

// JobCapability is one capability of one job, named.
type JobCapability struct {
	Job string `json:"job"`
	Capability
}

// RunnerLabel is one `runs-on:` label of a GitHub job as written. Expression
// is true when it holds a `${{ ... }}` expression, whole
// (`${{ matrix.os }}`) or in part (`runs-on=${{ github.run_id }}`).
type RunnerLabel struct {
	Label      string `json:"label"`
	Expression bool   `json:"expression,omitempty"`
	// Written is the single runs-on string this label was split from
	// (`team=a/pool=b`, the on-demand runner form), empty when the label
	// was written on its own. GitHub itself reads that string as one
	// label, so a pattern may match it whole.
	Written string `json:"written,omitempty"`
}

// RunnerCombination is the runner one matrix combination of a GitHub job
// asks for (Job.RunnerMatrix). Matrix holds the values written into its
// labels and group, keyed by matrix key.
type RunnerCombination struct {
	Matrix          map[string]string `json:"matrix"`
	Labels          []RunnerLabel     `json:"labels,omitempty"`
	Group           string            `json:"group,omitempty"`
	GroupExpression bool              `json:"groupExpression,omitempty"`
}

// ReusableCaller is one call of a reusable workflow, as seen from a job of
// the called workflow (Job.Callers).
type ReusableCaller struct {
	// Job is the calling job's name.
	Job string `json:"job"`
	// Permissions is the calling job's effective permissions (its own, its
	// workflow's, or, up a chain of calls, the first declared), nil when
	// nothing up the chain declares any: the assumed repository default.
	Permissions any `json:"permissions,omitempty"`
	// Triggers is the events the call runs on: those of the workflow at the
	// top of the chain, workflow_call left out.
	Triggers []string `json:"triggers,omitempty"`
	// BlockedTriggers is the part of Triggers an Actions policy blocks for
	// the calling job's workflow file.
	BlockedTriggers []string `json:"blockedTriggers,omitempty"`
	// EventPolicyEvidence is the evidence of a blocked job at the top of
	// the chain (the first one found), set with BlockedTriggers.
	EventPolicyEvidence string `json:"eventPolicyEvidence,omitempty"`
	// SecretsInherit is true when the call passes every secret; Secrets is
	// otherwise the explicit map, the called workflow's secret name to the
	// expression passed (resolved up the chain where it forwards one).
	SecretsInherit bool              `json:"secretsInherit,omitempty"`
	Secrets        map[string]string `json:"secrets,omitempty"`
	// With is the call's inputs, an input passed through from a caller up
	// the chain (`${{ inputs.x }}`) replaced by what that caller passes.
	With map[string]any `json:"with,omitempty"`
	// If is the calling job's own job-level `if:`, verbatim, "" when the
	// call is unconditional: the called workflow runs only on the events
	// it lets through (ClassifyGates reads it through the calling job).
	If string `json:"if,omitempty"`
}

// Action is a single invocation of a reusable third-party action.
// Uses is the full ref ("owner/repo@v4" or "owner/repo@<sha>"), With
// is the raw `with:` map (scope values may be strings, bools or
// numbers, hence `any`).
//
// Metadata, when present, carries facts resolved against the
// GitHub API (archived repo, ref kind, tag SHA). Zero-valued
// Metadata — or a nil pointer — means the collector did not look
// it up (no token, offline run, non-GitHub action). Policies that
// key on API evidence should treat absence as "unknown" and stay
// silent to avoid false positives.
//
// Comment holds the trailing `# comment` that workflow authors
// commonly add behind a hash-pinned reference to document the
// human-readable version (e.g. `@abc123… # v4.1.0`). Kept as the
// raw string after stripping leading whitespace + `#`.
type Action struct {
	Uses string         `json:"uses"`
	With map[string]any `json:"with,omitempty"`
	// WithText holds the string and boolean with: values as written, which
	// With can't give back: the workflow decoder reads `flag: no` as the
	// boolean false, where the runner passes the text `no`. A key of With
	// missing here has no known text. Only the nested resolution reads it.
	WithText map[string]string `json:"-"`
	// Env is the step's own `env:` block, which its with: values can read.
	// Only the collector reads it.
	Env map[string]string `json:"-"`
	// RefSources are, on an actions/checkout step whose `ref:` reads a step
	// or job output or an env variable, where its value comes from, sorted:
	// the collector follows it through the workflow file (#747). Empty on
	// every other step.
	RefSources []RefSource `json:"refSources,omitempty"`
	// Name is the step's `name:` from the workflow YAML, when the author
	// provided one. It is the only stable discriminator between two steps in
	// the same job that reference the same action: the line number tells them
	// apart within a scan but moves whenever unrelated code above them is
	// edited, so the name is what a run-over-run identifier can rely on.
	Name string `json:"name,omitempty"`
	// Line is the 1-based line number of the `uses:` directive in the
	// source workflow file. Populated by the provider collector so
	// action-level findings can point the reviewer at the exact step
	// instead of the surrounding job header. Zero when unknown.
	Line int `json:"line,omitempty"`
	// If is the step-level `if:` expression guarding this action step
	// (GitHub Actions), verbatim from the workflow YAML, "" when the
	// step is unconditional. Policies that reason per trigger can use
	// it to exclude the step from events its condition rules out.
	If       string          `json:"if,omitempty"`
	Metadata *ActionMetadata `json:"metadata,omitempty"`
	Comment  string          `json:"comment,omitempty"`
	// Nested is true when the step was not written in the scanned workflow but
	// pulled in by a composite action or a called workflow (spec 2026-10-16, R1).
	Nested bool `json:"nested,omitempty"`
	// Via is the chain of references the step was reached through, outermost
	// first, as written in the file that pulled each one in:
	// ["thomasboni/nested-actions-b@main", "thomasboni/nested-actions-d@main"].
	Via []string `json:"via,omitempty"`
	// DefinedIn locates the uses: line inside the container that holds it,
	// "owner/repo@ref:path/action.yml:9" (a local composite: "./.github/actions/x/action.yml:4").
	DefinedIn string `json:"definedIn,omitempty"`
	// LockedByLockfile is true when the runner executes the commit the
	// branch's workflow lockfile records for this step: the lockfile lists
	// the job's workflow file, that entry lists the reference (a step of a
	// remote composite action needs only its dependency entry), and the
	// reference has a dependency entry. GitHub applies the lockfile per
	// workflow file, the called one for a same-repo reusable workflow
	// (getplumber-examples/github-actions-miscellaneous-knowledge,
	// test/2026-12-18-lockfile-partial-onboarding, #658).
	LockedByLockfile bool `json:"lockedByLockfile,omitempty"`
	// LockfileUnlisted is true when the lockfile lists the job's workflow
	// file but not this reference, which the runner refuses: a step of the
	// workflow stops the whole run at startup, a step of a `./` or `$/`
	// composite fails that composite's step when it runs. A `[]` entry
	// gives the job no lockfile at runtime, so it marks only the workflow's
	// own steps (test/2026-12-18-lockfile-local-actions, #707).
	LockfileUnlisted bool `json:"lockfileUnlisted,omitempty"`
}

// RefSource is one place a checkout's ref comes from through step and job
// outputs.
type RefSource struct {
	// Ref is the reference the value starts from
	// ("github.event.workflow_run.head_sha"), an output the collector cannot
	// follow as written, or UnresolvedSource.
	Ref string `json:"ref"`
	// Conditions are the `if:` of the jobs and of the steps that set the
	// outputs on the way: when one does not hold, the output is empty.
	Conditions []string `json:"conditions,omitempty"`
}

// UnresolvedSource is the Ref of a value the collector cannot read, such as
// a command substitution.
const UnresolvedSource = "unresolved"

// WorkflowLockfile is the content of .github/workflows/actions.lock that
// lockfile coverage reads. References are kept the way Plumber compares
// them: owner and repository lowercased (gh actions-lock writes them so),
// the ref as written, since GitHub resolves a ref case-sensitively.
type WorkflowLockfile struct {
	Version string `json:"version"`
	// Workflows maps each onboarded workflow file, repository-relative, to
	// the references it lists.
	Workflows map[string][]string `json:"workflows"`
	// Dependencies are the references the lockfile records a commit for.
	Dependencies []string `json:"dependencies"`
}

// ActionMetadata mirrors the collector-side GitHubMetadata shape.
// Kept in internal/ir so policies can consume it via the serialised
// JSON input without internal/ir importing the collector package.
type ActionMetadata struct {
	RepoArchived bool `json:"repoArchived,omitempty"`
	RefExists    bool `json:"refExists,omitempty"`
	// RefKnownAbsent is true ONLY when the upstream API definitively
	// answered that the ref does not exist (a 404 / 422 on a readable
	// repo). It stays false when the ref could not be verified (private
	// repo, rate limit, network error) so impostor-commit (ISSUE-707)
	// never flags a valid SHA it merely failed to reach.
	RefKnownAbsent bool   `json:"refKnownAbsent,omitempty"`
	RefKind        string `json:"refKind,omitempty"`
	// RefCommitSha is set only when the pinned ref is the SHA of an
	// annotated tag OBJECT: it carries the commit that tag object
	// dereferences to. Empty for every other ref shape, including a
	// plain commit pin (there the ref already IS the commit).
	RefCommitSha     string `json:"refCommitSha,omitempty"`
	TagSha           string `json:"tagSha,omitempty"`
	LatestTag        string `json:"latestTag,omitempty"`
	LatestReleaseSha string `json:"latestReleaseSha,omitempty"`
	CommentVersion   string `json:"commentVersion,omitempty"`
	CommentTagSha    string `json:"commentTagSha,omitempty"`
	RefIsAmbiguous   bool   `json:"refIsAmbiguous,omitempty"`
	// RefBranchDiffers is true when the branch an ambiguous ref also
	// names points to another commit than the tag. The runner refuses a
	// lockfile entry for such a ref and the job does not start (#700).
	RefBranchDiffers bool `json:"refBranchDiffers,omitempty"`
	// RefIsImmutableRelease is true when the ref is a tag whose GitHub
	// release is immutable: the tag can never move again, so the
	// pin-by-SHA control (ISSUE-701) treats it as pinned. False when the
	// tag has no release, the release is mutable, or the lookup failed.
	RefIsImmutableRelease bool     `json:"refIsImmutableRelease,omitempty"`
	Advisories            []string `json:"advisories,omitempty"`
	// AdvisorySeverities maps a GHSA id of Advisories to the severity the
	// GitHub Advisory Database rates it with, lower-cased (low, medium,
	// high, critical); an id it did not rate is absent. The path assembly
	// caps an ISSUE-703 path by the worst of them.
	AdvisorySeverities map[string]string `json:"advisorySeverities,omitempty"`
	// StargazersCount is the action repository's star count, resolved
	// from the GitHub API at collect time. Consumed by the authorized-
	// sources control (ISSUE-713) to enforce a minimum-stars trust
	// threshold. Zero when enrichment did not run or the repo was
	// unreachable — policies must abstain rather than flag on absence.
	StargazersCount int `json:"stargazersCount,omitempty"`
	// MutableRemoteExec, when set, records that the action's own source
	// fetches code or a download-steering manifest from a MOVING ref
	// (main/master/HEAD/…) at runtime — so pinning this action by SHA
	// does not make its execution immutable. Nil when the source was not
	// analysed (offline, non-github.com host, trusted owner) or nothing
	// mutable was found. Consumed by the mutable-remote-exec control.
	MutableRemoteExec *MutableRemoteExec `json:"mutableRemoteExec,omitempty"`
	// RedirectedOwner is the owner the action's repository currently
	// reports as its full_name (the metadata lane's own `GET
	// repos/{owner}/{repo}` call), when it differs from the `uses`
	// owner, case insensitive. GitHub keeps the old owner/repo path
	// resolving after a rename or an organisation transfer, so this is
	// who can actually change the code, not who the workflow still
	// names. Empty when the names agree or the repository could not be
	// read.
	RedirectedOwner string `json:"redirectedOwner,omitempty"`
}

// MutableRemoteExec describes a mutable-remote-code signal found inside
// a third-party action's own source. Tier separates the two risk levels
// the control reports:
//
//   - "exec" — a script (.sh/.py/…) fetched from a moving ref and
//     executed, or a `curl … | sh` pipe. Direct remote code execution.
//   - "data" — a data manifest (.json/.yaml) pulled from a moving ref
//     that steers a later binary download. Weaker: not executed itself.
type MutableRemoteExec struct {
	Tier string `json:"tier"`
	URL  string `json:"url"`
	Ref  string `json:"ref,omitempty"`
	File string `json:"file"`
	// DownloadGuard is the tool name when the fetch sits under a
	// preinstalled-tool guard (`if ! command -v X`, `command -v X ||`,
	// `which X ||`, `[ -x <path> ] ||`, `test -x ... ||`, `type X
	// >/dev/null ||`): the download never runs on a runner where X is
	// already on PATH. A check on a file keeps its path (it holds a `/`):
	// X on PATH says nothing about that file. Empty when no such guard
	// wraps the fetch.
	DownloadGuard string `json:"downloadGuard,omitempty"`
	// OtherDownloadGuards are the other guards when the action has several
	// guarded downloads: none runs only when all these tools and
	// DownloadGuard are there.
	OtherDownloadGuards []string `json:"otherDownloadGuards,omitempty"`
	// DownloadVerified is true when a checksum or signature check
	// (sha256sum -c/--check, shasum -a 256/512 -c, sha512sum -c, gpg
	// --verify, cosign verify-blob, or a literal 64-hex digest compared
	// with the downloaded file) follows the fetch in the same step or
	// the next: the content is pinned even though the ref is not.
	DownloadVerified bool `json:"downloadVerified,omitempty"`
}

// Image references a container image (job image, service, step base).
// CredentialsPassword carries the literal value of the image's
// `credentials.password` field (GitHub Actions `jobs.*.container`; a
// service's goes to Job.ServicePasswords). It is the raw YAML string — `${{ secrets.X }}`
// expressions come through as the template itself, so policies can
// distinguish a secret reference from a hard-coded literal.
type Image struct {
	Name                string `json:"name"`
	Tag                 string `json:"tag,omitempty"`
	Digest              string `json:"digest,omitempty"`
	Registry            string `json:"registry,omitempty"`
	CredentialsPassword string `json:"credentialsPassword,omitempty"`
	// Unresolved reports that the reference still held a `$VARIABLE` when it
	// was parsed, so Registry, Name and Tag describe a placeholder rather
	// than an image. A rule that judges a registry or a tag must skip such an
	// image: those fields are present and WRONG, not absent, so a rule that
	// merely checks for emptiness would answer confidently over a guess.
	//
	// The zero value is "resolved", so every hand-built fixture and every
	// provider that does not set it behaves exactly as before.
	Unresolved bool `json:"unresolved,omitempty"`
	// Line is the 1-based source line of the image reference, 0 when
	// unknown. Image rules report it instead of the job header.
	Line int `json:"line,omitempty"`
}

// Include models an external pipeline fragment pulled into the current one.
// Path is a normalized form of Source suitable for comparison against a
// user-declared required component/template list (version suffix and
// instance URL prefix stripped). AltPath optionally carries a second
// candidate path — some collectors (Plumber-augmented templates)
// know a template under two equivalent names and both should match.
// OverriddenJobs enumerates the jobs inherited from this include whose
// behaviour was overridden locally with one of the CI/CD keys that
// meaningfully change semantics (script, image, rules, …).
type Include struct {
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Ref     string `json:"ref,omitempty"`
	Current string `json:"current,omitempty"`
	Path    string `json:"path,omitempty"`
	AltPath string `json:"altPath,omitempty"`
	// Project is the project path of a project include, as written in its
	// `include: project:` entry (`group/project`), without the ref and
	// without the file (Source carries the file). Empty for the other kinds.
	Project string `json:"project,omitempty"`
	// TemplatePath is the template's own identity, read from its pinned
	// ref rather than from where its file happens to live. A template
	// repository can tag a file under a name that has nothing to do with
	// its file path (a template "gitleaks" served from
	// jobs/gitleaks/gitleaks.yml, say), in which case neither Path nor
	// AltPath ever equals what a policy requires - only this field does.
	// Empty when the collector could not establish it.
	TemplatePath  string `json:"templatePath,omitempty"`
	Nested        bool   `json:"nested,omitempty"`
	ComponentName string `json:"componentName,omitempty"`
	// RefIsAmbiguous is set by the collector when the include's
	// symbolic ref resolves upstream as BOTH a tag and a branch
	// (ref-confusion, ISSUE-402). Zero-valued when the ref is a SHA,
	// `~latest`, or when the API probe could not confirm both — the
	// rule fires only on a positive double-hit, so a degraded probe
	// never invents a finding.
	RefIsAmbiguous bool `json:"refIsAmbiguous,omitempty"`
	// OriginFile + OriginLine point at the line in the user's
	// .gitlab-ci.yml that introduced this include. They let rules
	// emit findings with a clickable source pointer instead of a
	// repo-level "somewhere in the config" reference. Empty for
	// nested includes pulled in transitively by an upstream
	// component.
	OriginFile string `json:"originFile,omitempty"`
	OriginLine int    `json:"originLine,omitempty"`
	// OriginHash is a stable identifier for the origin of this
	// include, used by external tooling to deduplicate the same
	// upstream source across pipelines.
	OriginHash     uint64          `json:"originHash,omitempty"`
	OverriddenJobs []OverriddenJob `json:"overriddenJobs,omitempty"`
	// OverrideFingerprint is the canonical digest of the override
	// content above (see OverrideFingerprint). It lets a consumer tell
	// "the same override as last time" from "the override changed"
	// without carrying the content itself. Empty when nothing is
	// overridden.
	OverrideFingerprint string `json:"overrideFingerprint,omitempty"`
}

// Function references a GitLab CI/CD Function (docs.gitlab.com/ci/functions)
// — a job's `run:` step's `func:` (or deprecated `step:`) reference. Kind
// classifies the reference form: "oci" (registry/path:tag or @sha256:
// digest — the supported form), "local" (relative/absolute filesystem
// path — same-repo, no supply-chain concern), "builtin" (builtin://...,
// shipped inside the runner — no supply-chain concern either), "unknown"
// (a structured value the collector could not read), or "git" (the deprecated
// git-repository loading form, host/path@ref with no OCI tag).
type Function struct {
	Name string `json:"name,omitempty"`
	Ref  string `json:"ref"`
	Kind string `json:"kind"`
	// Deprecated is true when the step used the legacy `step:` key
	// (renamed to `func:`) or Kind is "git" (deprecated git-repository
	// loading, superseded by OCI registry refs).
	Deprecated bool `json:"deprecated,omitempty"`
}

// OverriddenJob captures a single job whose inherited definition was
// locally overridden. Keys is the list of CI/CD fields (script, image,
// rules, …) whose values were redefined in the pipeline configuration.
type OverriddenJob struct {
	Name string   `json:"name"`
	Keys []string `json:"keys,omitempty"`
	// Values holds the whole local job block exactly as the user's own
	// configuration declares it, Keys being only the CI/CD keywords the
	// override regex matched inside it. It exists to feed the override
	// fingerprint, which digests the block as a whole so that any change
	// to the overriding job moves it, and is never serialised: this IR is
	// the policy engine's input and can be dumped, so the user's job
	// content must not travel with it. What leaves the CLI about an
	// override is the fingerprint, the job name and the key names, never
	// the content behind them.
	Values map[string]any `json:"-"`
}

// Branch is a branch of the source repository as seen by the collector.
// Fields beyond Name/Protected are populated from the provider's branch
// protection API (GitLab /api/v4/projects/:id/protected_branches, the
// GitHub equivalent, …). They stay zero-valued when the collector did
// not fetch protection settings.
//
// ProtectionDetailsKnown distinguishes "we have authoritative data and
// the rule values just happen to be zero" from "we don't have the data
// at all" (e.g. GitHub's /branches/{name}/protection endpoint is admin-
// only and returned 403 on a content-only token). Without this flag,
// the rego rule that checks codeOwnerApprovalRequired would false-
// positive every branch on a read-only GitHub token, because the field
// would default to false even though we never observed the truth.
// Rules that depend on the detail fields must guard on this.
type Branch struct {
	Name                      string `json:"name"`
	Protected                 bool   `json:"protected"`
	ProtectionPattern         string `json:"protectionPattern,omitempty"`
	AllowForcePush            bool   `json:"allowForcePush,omitempty"`
	CodeOwnerApprovalRequired bool   `json:"codeOwnerApprovalRequired,omitempty"`
	MinPushAccessLevel        int    `json:"minPushAccessLevel,omitempty"`
	MinMergeAccessLevel       int    `json:"minMergeAccessLevel,omitempty"`
	ProtectionDetailsKnown    bool   `json:"protectionDetailsKnown,omitempty"`
}

// TagProtection is what tagMustBeProtected reads: the provider's tag
// protection rules and the repository's existing tags. Known is false when
// either could not be read authoritatively (missing token scope, a 404 on
// an instance without rulesets), and the rule then abstains rather than
// flag every pattern: no data never reads as "no protection".
//
// Patterns in Include, Exclude and Tags share one glob dialect, matched
// with "/" as the separator: `*` stops at a slash, `**` crosses it. Each
// collector translates its provider's own wildcard syntax into it
// (GitHub's fnmatch already stops at a slash; GitLab's `*` does not, so it
// becomes `**`), so the rule never has to know which provider it reads.
type TagProtection struct {
	Known bool                `json:"known"`
	Rules []TagProtectionRule `json:"rules,omitempty"`
	// Tags are the existing tag names, refs/tags/ stripped. The listing
	// is capped; TagsTruncated says the cap was hit, which can only hide
	// a finding (a matching tag not seen), never invent one.
	Tags          []string `json:"tags,omitempty"`
	TagsTruncated bool     `json:"tagsTruncated,omitempty"`
}

// TagProtectionOrNil returns p.TagProtection, nil-safe on p.
func (p *NormalizedPipeline) TagProtectionOrNil() *TagProtection {
	if p == nil {
		return nil
	}
	return p.TagProtection
}

// TagProtectionRule is one rule protecting tags: a GitLab protected tag,
// or an active GitHub tag ruleset (repository or inherited from the
// organization). Rules are judged per protection across all of them, the
// way GitHub layers rulesets: one rule blocking updates and another
// restricting creation on the same pattern together protect it.
type TagProtectionRule struct {
	// ID is the protected tag's name on GitLab, the ruleset id on GitHub.
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Source string `json:"source"`
	// Include and Exclude are the tag name patterns the rule targets,
	// in the shared glob dialect above.
	Include           []string `json:"include"`
	Exclude           []string `json:"exclude,omitempty"`
	BlocksUpdate      bool     `json:"blocksUpdate"`
	BlocksDeletion    bool     `json:"blocksDeletion"`
	RestrictsCreation bool     `json:"restrictsCreation"`
}

// TagProtectionRule.Source values.
const (
	TagRuleSourceProtectedTag        = "protected_tag"
	TagRuleSourceRepositoryRuleset   = "repository_ruleset"
	TagRuleSourceOrganizationRuleset = "organization_ruleset"
	TagRuleSourceEnterpriseRuleset   = "enterprise_ruleset"
)

// MRApprovalRule is one merge-request approval rule (GitLab: Settings >
// Merge requests > Approval rules). It carries the rule's stable identity
// and the fields the approval-rule controls check: how many approvals it
// requires and whether it covers all protected branches.
type MRApprovalRule struct {
	// ID is GitLab's approval-rule ID, stringified. It is stable for the
	// rule's lifetime (it churns only on delete-and-recreate, which is a
	// new rule), so ISSUE-502 keys its finding identity on ID rather than
	// on the renameable Name, per the #370 volatile-field discipline.
	ID string `json:"id"`
	// Name is the human label. It renders in findings but is deliberately
	// NOT an identity field: renaming a rule must not re-key its finding.
	Name string `json:"name,omitempty"`
	// ApprovalsRequired is how many approvals the rule mandates.
	ApprovalsRequired int `json:"approvalsRequired"`
	// AppliesToAllProtectedBranches is GitLab's explicit "all protected
	// branches" flag. ISSUE-504 requires at least one rule to carry it.
	AppliesToAllProtectedBranches bool `json:"appliesToAllProtectedBranches,omitempty"`
	// ProtectedBranchCount is how many specific protected branches the rule
	// is scoped to. Zero means it is scoped to none in particular, which
	// GitLab treats as covering all branches; ISSUE-502 checks a rule that
	// covers all protected branches (the explicit flag OR a zero count).
	ProtectedBranchCount int `json:"protectedBranchCount"`
}

// SettingsVariable is one project CI/CD settings variable (GitLab: Settings >
// CI/CD > Variables). It carries the variable's identity and its
// security-relevant flags only: the value is never projected, per the #370
// variable-sensitivity tiers, so a finding can name an exposed variable
// without carrying its secret. Type is GitLab's variable_type ("env_var" or
// "file"); Environment is the environment scope ("*" for all).
type SettingsVariable struct {
	Name string `json:"name"`
	// Type and Environment always serialize (no omitempty): both are
	// identity fields for the cicdVariablesMustBe* controls, and the rules
	// read them unconditionally, so an absent key would break the finding
	// or leave an inconsistent identity. GitLab always supplies both
	// ("env_var"/"file" and the environment scope, "*" for all).
	Type        string `json:"type"`
	Environment string `json:"environment"`
	Protected   bool   `json:"protected"`
	Masked      bool   `json:"masked"`
}

// BehaviorWhenCommitIsAdded values, ordered by strictness: what happens to
// existing approvals when a new commit lands on an open merge request.
// ISSUE-503 treats the configured expectation as a minimum on this ladder
// (keep < remove code-owner approvals < remove all), matching the legacy
// platform's ordinal comparison.
const (
	MRApprovalBehaviorKeepApprovals            = "keep_approvals"
	MRApprovalBehaviorRemoveCodeOwnerApprovals = "remove_approvals_by_code_owners"
	MRApprovalBehaviorRemoveAllApprovals       = "remove_all_approvals"
)

// MRApprovalSettings are the project-level merge-request approval settings
// (GitLab: Settings > Merge requests), normalized to positive-security form:
// every boolean is true when the safer choice is in effect, regardless of the
// polarity GitLab's API uses (merge_requests_author_approval, for example, is
// inverted at projection). Read by the
// mergeRequestApprovalSettingsMustBeCompliant control (ISSUE-503).
type MRApprovalSettings struct {
	// PreventApprovalByAuthor is true when MR authors cannot approve their
	// own merge requests (GitLab: !merge_requests_author_approval).
	PreventApprovalByAuthor bool `json:"preventApprovalByAuthor"`
	// PreventApprovalsByCommitters is true when users who committed to an MR
	// cannot approve it (GitLab: merge_requests_disable_committers_approval).
	PreventApprovalsByCommitters bool `json:"preventApprovalsByCommitters"`
	// PreventEditingApprovalRulesInMR is true when approval rules cannot be
	// overridden per merge request
	// (GitLab: disable_overriding_approvers_per_merge_request).
	PreventEditingApprovalRulesInMR bool `json:"preventEditingApprovalRulesInMR"`
	// RequireReAuthToApprove is true when approving requires
	// re-authentication (GitLab: require_password_to_approve).
	RequireReAuthToApprove bool `json:"requireReAuthToApprove"`
	// BehaviorWhenCommitIsAdded is one of the MRApprovalBehavior* values,
	// derived from GitLab's reset_approvals_on_push and
	// selective_code_owner_removals flags.
	BehaviorWhenCommitIsAdded string `json:"behaviorWhenCommitIsAdded"`
}

// MRSettings are the project-level merge-request/merge settings, carried in raw
// form (not positive-security) so the mergeRequestSettingsMustBeCompliant
// control (ISSUE-506) can compare each field against the operator's configured
// expectation for exact equality. Field semantics mirror GitLab's project
// payload (Settings > Merge requests).
type MRSettings struct {
	// MergeMethod is the project's merge method: "merge", "ff", or
	// "rebase_merge" (GitLab: merge_method).
	MergeMethod string `json:"mergeMethod"`
	// SquashOption is the project's squash policy: "never", "always",
	// "default_on", or "default_off" (GitLab: squash_option).
	SquashOption string `json:"squashOption"`
	// MergePipelinesEnabled is true when merged results pipelines are enabled
	// (GitLab: merge_pipelines_enabled; Premium/Ultimate).
	MergePipelinesEnabled bool `json:"mergePipelinesEnabled"`
	// MergeTrainsEnabled is true when merge trains are enabled
	// (GitLab: merge_trains_enabled; Premium/Ultimate).
	MergeTrainsEnabled bool `json:"mergeTrainsEnabled"`
	// AllowMergeOnSkippedPipeline is true when an MR can be merged while its
	// pipeline is skipped (GitLab: allow_merge_on_skipped_pipeline).
	AllowMergeOnSkippedPipeline bool `json:"allowMergeOnSkippedPipeline"`
	// ResolveOutdatedDiffDiscussions is true when outdated diff discussions are
	// auto-resolved on push (GitLab: resolve_outdated_diff_discussions).
	ResolveOutdatedDiffDiscussions bool `json:"resolveOutdatedDiffDiscussions"`
	// PrintingMergeRequestLinkEnabled is true when the MR-creation link is
	// printed on push (GitLab: printing_merge_request_link_enabled).
	PrintingMergeRequestLinkEnabled bool `json:"printingMergeRequestLinkEnabled"`
	// RemoveSourceBranchAfterMerge is true when the source branch is deleted by
	// default after merge (GitLab: remove_source_branch_after_merge).
	RemoveSourceBranchAfterMerge bool `json:"removeSourceBranchAfterMerge"`
	// PipelinesMustSucceed is true when a merge request can only be merged
	// with a successful pipeline (GitLab: only_allow_merge_if_pipeline_succeeds).
	PipelinesMustSucceed bool `json:"pipelinesMustSucceed"`
	// AllThreadsMustBeResolved is true when every thread must be resolved
	// before a merge (GitLab: only_allow_merge_if_all_discussions_are_resolved).
	AllThreadsMustBeResolved bool `json:"allThreadsMustBeResolved"`
	// UnreadGates names the merge gates (config keys pipelinesMustSucceed,
	// allThreadsMustBeResolved) whose value above was NOT read: a platform
	// snapshot stored before they existed carries neither, and the projection
	// then holds a false nobody read. The control evaluator leaves those keys
	// out of the comparison (I5). Hidden from the rules (json "-"): they never
	// see it.
	UnreadGates []string `json:"-"`
}

// MemberCounts are a project's member counts per role. Total counts every
// member at any level (Guests and Reporters included), the three named roles
// count exactly that role; a user appears once, at their highest level.
type MemberCounts struct {
	Owners      int `json:"owners"`
	Maintainers int `json:"maintainers"`
	Developers  int `json:"developers"`
	Total       int `json:"total"`
}

// AnalyzedWorkflow is one GitHub workflow file a scan read, retained for the
// JSON report so a consumer knows which files produced the findings (#443).
type AnalyzedWorkflow struct {
	Path    string
	Content string
}

// InvalidWorkflow is one GitHub workflow file a scan fetched but could not
// parse as a workflow (an undefined YAML anchor, a tab-indented block, a
// duplicate key, a syntax error). GitHub refuses to run such a file and
// shows it as invalid on the Actions tab; it holds no job, so it is
// reported through ISSUE-423 rather than silently dropped or treated as a
// collection failure.
type InvalidWorkflow struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// Repository exposure values carried by NormalizedPipeline.Visibility.
const (
	VisibilityPublic  = "public"
	VisibilityPrivate = "private"
	VisibilityUnknown = "unknown"
)

// NormalizeVisibility maps a provider's visibility string to the three values
// the situation facts understand. GitLab's "internal" is private: an outsider
// cannot read it.
func NormalizeVisibility(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "public":
		return VisibilityPublic
	case "private", "internal":
		return VisibilityPrivate
	}
	return VisibilityUnknown
}

// CacheModeDecl is a GitHub `cache-mode:` declaration. Value is the text as
// written. Effective is the access it grants (read, write, write-only or
// none), the same on every run: GitHub accepts an expression there only
// when it reads no context. Effective is empty when the value grants
// nothing GitHub would run (an unknown word, or an expression reading a
// context, which makes the workflow file invalid). Level says whether the
// job declares it or inherits its workflow's; Line is the declaration's.
type CacheModeDecl struct {
	Value     string `json:"value"`
	Effective string `json:"effective,omitempty"`
	Line      int    `json:"line"`
	Level     string `json:"level"`
}

// CacheRef is one cache a job restores, saves or both. A Prefix entry is a
// key family: restored, it takes the most recent cache whose key starts
// with Key, not only the one equal to it (GitHub actions/cache
// restore-keys, or a caching action that keys on a fixed prefix followed
// by a hash only known at run time); saved, its key is Key followed by
// such a part. Uses and Line are the step that declares it (GitHub), so a
// finding on that step can find its caches.
type CacheRef struct {
	// Key is what a restore and a save must share for one to read the
	// other: the actions/cache key as written, or the key a caching action
	// builds (its discriminators included: a dependency path, a buildx
	// scope, a job id). Family is the name a reader recognizes, the key
	// without the part that tells two caches of one kind apart; empty when
	// it is the key itself.
	Key    string   `json:"key,omitempty"`
	Family string   `json:"family,omitempty"`
	Paths  []string `json:"paths,omitempty"`
	Mode   string   `json:"mode"` // "restore", "save" or "both"
	Prefix bool     `json:"prefix,omitempty"`
	Uses   string   `json:"uses,omitempty"`
	Line   int      `json:"line,omitempty"`
	// Parts is the discriminators of the real key a caching action builds
	// itself, resolved to a concrete value, by name: "os", "arch"
	// (read off the job's own runs-on, every caching action), "version"
	// and "manager" (setup-node, setup-python, setup-go; the input that
	// gives it, when it is a literal, never a `.nvmrc`/a `*-version-file`
	// or an expression), "job" and "key" (Swatinem/rust-cache, the job id
	// and the key/shared-key input when literal). A discriminator this
	// program cannot resolve is absent here, never guessed; the situation
	// layer's key-template match (control/cachekeys.go) then leaves it an
	// open placeholder.
	Parts map[string]string `json:"parts,omitempty"`
}

// ArtifactRef is one artifact a job produces or consumes. An empty Name and
// an empty Pattern on a consume entry mean "every artifact of the workflow".
// Pattern is a consume entry's glob over artifact names (GitHub
// download-artifact's `pattern:` input).
type ArtifactRef struct {
	Name    string   `json:"name,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Mode    string   `json:"mode"` // "produce" or "consume"
	// CrossRun is true on a consume entry that reads another workflow
	// run's artifacts (GitHub download-artifact with a run-id input), the
	// one way an artifact crosses workflow files.
	CrossRun bool `json:"crossRun,omitempty"`
}
