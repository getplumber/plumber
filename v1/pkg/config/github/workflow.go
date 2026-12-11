package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Workflow struct {
	control.Toggle

	ScriptInjection      ScriptInjection      `json:"script_injection"`
	EnvInjection         EnvInjection         `json:"env_injection"`
	DangerousTriggers    DangerousTriggers    `json:"dangerous_triggers"`
	UntrustedCheckout    UntrustedCheckout    `json:"untrusted_checkout"`
	UntrustedCacheWrites UntrustedCacheWrites `json:"untrusted_cache_writes"`
	MissingPermissions   MissingPermissions   `json:"missing_permissions"`
	WriteAllPermissions  WriteAllPermissions  `json:"write_all_permissions"`
	RequiredActions      RequiredActions      `json:"required_actions"`
	InvalidWorkflows     InvalidWorkflows     `json:"invalid_workflows"`
}

type ScriptInjection struct {
	control.Toggle
}

type EnvInjection struct {
	control.Toggle
}

type DangerousTriggers struct {
	control.Toggle
}

type UntrustedCheckout struct {
	control.Toggle
}

type UntrustedCacheWrites struct {
	control.Toggle

	ExemptWorkflows []string `json:"exempt_workflows,omitzero"`

	ExemptJobs []string `json:"exempt_jobs,omitzero"`
}

type MissingPermissions struct {
	control.Toggle
}

type WriteAllPermissions struct {
	control.Toggle
}

type RequiredActions struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

type InvalidWorkflows struct {
	control.Toggle
}

func defaultWorkflow() Workflow {
	return Workflow{
		Enabled: true,
		ScriptInjection: ScriptInjection{
			Enabled: true,
		},
		EnvInjection: EnvInjection{
			Enabled: true,
		},
		DangerousTriggers: DangerousTriggers{
			Enabled: true,
		},
		UntrustedCheckout: UntrustedCheckout{
			Enabled: true,
		},
		UntrustedCacheWrites: UntrustedCacheWrites{
			Enabled:         true,
			ExemptWorkflows: []string{},
			ExemptJobs:      []string{},
		},
		MissingPermissions: MissingPermissions{
			Enabled: true,
		},
		WriteAllPermissions: WriteAllPermissions{
			Enabled: true,
		},
		RequiredActions: RequiredActions{
			RequiredGroups: [][]string{},
		},
		InvalidWorkflows: InvalidWorkflows{
			Enabled: true,
		},
	}
}

func workflow() control.Control {
	return control.Control{
		Name:        "workflow",
		Description: "The workflows' triggers, permissions and scripts, and the actions they must use.",
		Checks: []control.Check{
			{
				ID:          "CTRL-207",
				Name:        "script_injection",
				Title:       "Workflows must not inject user input in scripts",
				Description: "Detects workflow run scripts that inline user-controlled template expressions directly, letting attacker-controlled values break out and execute commands.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-207",
						Severity:    control.SeverityCritical,
						Title:       "Template injection in workflow script",
						Description: "A GitHub Actions workflow inlines user-controlled template expressions (github.event.*, github.head_ref, ...) directly into a `run:` shell script. Attacker-controlled values such as PR titles, issue bodies or fork branch names can break out of the intended string and execute arbitrary commands with the job's secrets.",
						Remediation: "Move the template expression into an `env:` binding first, then reference the environment variable from the shell (`\"$TITLE\"`). Shell expansion of a bound variable quotes the value and neutralises injection payloads.",
						Role:        control.RoleEntry,
						EntryKind:   control.EntryUntrustedExpression,
					},
				},
			},
			{
				ID:          "CTRL-209",
				Name:        "env_injection",
				Title:       "Workflows must not write untrusted content to $GITHUB_ENV",
				Description: "Detects workflows that write user-controlled content to GITHUB_ENV or GITHUB_PATH, letting an attacker override variables or hijack later steps.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-209",
						Severity:    control.SeverityHigh,
						Title:       "Untrusted content written to $GITHUB_ENV or $GITHUB_PATH",
						Description: "A GitHub Actions `run:` step appends a user-controlled value (PR title, issue body, fork branch name, ...) to `$GITHUB_ENV` or `$GITHUB_PATH`. The appended value becomes an environment variable or PATH entry for every subsequent step in the job. An attacker who controls the value can override existing variables (for example `NODE_OPTIONS=--require=./exfil.js`) or inject a malicious directory at the front of PATH, hijacking any later `npm`, `bash`, etc. invocation and exfiltrating secrets from privileged triggers.",
						Remediation: "Do not write user-controlled values into `$GITHUB_ENV` or `$GITHUB_PATH`. If you must propagate a value derived from user input, bind it through an `env:` block first (`env: { TITLE: ${{ github.event.issue.title }} }`) and validate/escape it before writing, or pass it as a step output instead. Restrict workflows touching these files to non-PR triggers when possible.",
						Role:        control.RoleEntry,
						EntryKind:   control.EntryUntrustedExpression,
					},
				},
			},
			{
				ID:          "CTRL-802",
				Name:        "dangerous_triggers",
				Title:       "Workflows must not use dangerous triggers",
				Description: "Detects workflows reachable via a trigger that runs with base-repository secrets while being influenceable by an unprivileged caller, combined with checking out fork-controlled code.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-802",
						Severity:    control.SeverityCritical,
						Title:       "Dangerous workflow trigger",
						Description: "A GitHub Actions job is reachable via a trigger that runs with the base repository's secrets while being influenceable by an unprivileged caller (`workflow_run`, `issue_comment`, `pull_request_review`, `pull_request_review_comment`, `discussion`, `discussion_comment`, `gollum`, `fork`) AND it checks out fork-controlled code. The `pull_request_target` case is owned by ISSUE-804 (pull-request-target-with-head-checkout). This is the same exploit class as the March 2025 tj-actions/changed-files supply-chain compromise (CVE-2025-30066).",
						Remediation: "Prefer the standard `pull_request` trigger unless access to base-repo secrets is strictly required. If a secret-bearing trigger is necessary, never check out fork content and never render github.event.* / github.head_ref into shell commands. For `workflow_run`, keep the job restricted to non-secret-bearing steps.",
						Role:        control.RoleEntry,
						EntryKind:   control.EntryPRTarget,
					},
				},
			},
			{
				ID:          "CTRL-804",
				Name:        "untrusted_checkout",
				Title:       "pull_request_target workflows must not check out the PR head",
				Description: "Detects pull_request_target workflows that explicitly check out the pull request head, combining access to base-repo secrets with PR-author-controlled code.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-804",
						Severity:    control.SeverityCritical,
						Title:       "pull_request_target workflow explicitly checks out the PR head",
						Description: "A workflow triggered by `pull_request_target` calls `actions/checkout` with an explicit `ref:` pointing at the pull request's head (e.g. `github.event.pull_request.head.sha`, `github.head_ref`). This is the exact pattern behind the March 2025 tj-actions/changed-files compromise (CVE-2025-30066): the workflow has access to the base repository's secrets AND it executes code controlled by the PR author. Any shell step that runs after the checkout is a direct path to secret exfiltration. Unlike the broader dangerous-triggers check (ISSUE-802) which flags the trigger itself, this rule flags the actual exploitable combination.",
						Remediation: "Either switch to the standard `pull_request` event (runs in the fork's context, no base-repo secrets), or remove the explicit `ref:` input so `actions/checkout` falls back to the base repository's SHA. If cross-context code must be examined, split the job: a small pull_request_target job gathers metadata, then hands off to a separate pull_request workflow that executes the fork code.",
						Role:        control.RoleEntry,
						EntryKind:   control.EntryPRTarget,
					},
				},
			},
			{
				ID:          "CTRL-705",
				Name:        "untrusted_cache_writes",
				Title:       "Untrusted triggers must not write the cache",
				Description: "Flags jobs granted cache write (cache-mode: write or write-only) on an event GitHub restricts to read-only cache access, such as pull_request_target, issue_comment or workflow_run: code in such a run can poison the caches default-branch runs restore. Exempted workflows and jobs are listed as accepted risk.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-705",
						Severity:    control.SeverityHigh,
						Title:       "Untrusted trigger granted cache write",
						Description: "A job runs on an event GitHub restricts to read-only cache access (pull_request_target, issue_comment, workflow_run and every other event that runs on the default branch, apart from push, workflow_dispatch, repository_dispatch, delete, registry_package, page_build and schedule), and its `cache-mode:` (on the job or its workflow) is `write` or `write-only`. GitHub isolates caches by ref, and a run restores caches from its own ref and from the default branch. The explicit grant lifts GitHub's read-only default, so code running in that job (a comment body, a pull request's head, an upstream run's artifact) can create or overwrite caches that every default-branch run restores, including release and publish jobs.",
						Remediation: "Set `cache-mode: read` on the job (or the workflow) for these events, and keep the cache maintained by a trusted workflow, for example one triggered by `push` on the default branch. If the job must write the cache and runs no untrusted code, list it under `github.workflow.untrusted_cache_writes.exempt_jobs` or its workflow under `github.workflow.untrusted_cache_writes.exempt_workflows` to accept the risk.",
						Role:        control.RoleEntry,
						EntryKind:   control.EntryPoisonedCache,
					},
				},
			},
			{
				ID:          "CTRL-801",
				Name:        "missing_permissions",
				Title:       "Workflows must declare permissions",
				Description: "Verifies that workflows declare an explicit permissions block instead of falling back to the repository's default GITHUB_TOKEN permissions.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-801",
						Severity:    control.SeverityMedium,
						Title:       "Workflow has no explicit `permissions:` block",
						Description: "A GitHub Actions workflow declares neither a workflow-level nor per-job `permissions:` block. The runner then falls back to the repository-wide default GITHUB_TOKEN permissions (often `contents: write` or `read-all`), giving every step more authority than it needs. Any compromise (unpinned action, template-injection, cache poisoning) inherits the full default scope.",
						Remediation: "Declare the narrowest permissions explicitly: `permissions: { contents: read }` at the workflow level and widen per-job only when a step needs to push, comment on issues, etc. This enforces the principle of least privilege regardless of the repo default setting.",
						Role:        control.RolePrivilege,
					},
				},
			},
			{
				ID:          "CTRL-803",
				Name:        "write_all_permissions",
				Title:       "Workflow must not grant write-all permissions",
				Description: "Detects workflow permissions blocks that grant write-all, giving the GITHUB_TOKEN write access to every API scope.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-803",
						Severity:    control.SeverityHigh,
						Title:       "Excessive workflow permissions",
						Description: "A GitHub Actions job's effective permissions block grants `write-all`, giving its GITHUB_TOKEN write access to every API scope regardless of what the job actually needs. Paired with a compromise through injection, dangerous triggers or a malicious action, this amplifies impact to full repository control.",
						Remediation: "Declare the narrowest permissions block that lets the job do its work. Prefer `permissions: { contents: read }` at the workflow level and grant additional scopes only on the jobs that truly need them.",
						Role:        control.RolePrivilege,
					},
				},
			},
			{
				ID:          "CTRL-417",
				Name:        "required_actions",
				Title:       "Workflows must include required actions",
				Description: "Verifies that every action or reusable workflow declared as required in the configuration is actually referenced by the project's workflows.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-417",
						Severity:    control.SeverityHigh,
						Title:       "Required action or reusable workflow is missing",
						Description: "A GitHub action or reusable workflow declared as required in `github.workflow.required_actions.required_groups` is not referenced by any job or step in the project's `.github/workflows/` files. The missing reference means a mandatory security scan, compliance check, or organization-wide workflow is not actually running on this repository.",
						Remediation: "Add a `uses: <owner>/<repo>[@<ref>]` step that references the required action, or a `jobs.<name>.uses: <owner>/<repo>/.github/workflows/<file>.yml@<ref>` job that calls the required reusable workflow. The exact path declared in `.plumber.yaml` under `github.workflow.required_actions` is matched ref-agnostically, so any pinned ref works.",
						Role:        control.RoleGate,
					},
				},
			},
			{
				ID:          "CTRL-423",
				Name:        "invalid_workflows",
				Title:       "Workflow files must be valid",
				Description: "Verifies that every workflow file under .github/workflows can be parsed as YAML; GitHub shows a file it cannot read as invalid and does not run it, so that workflow silently does nothing. GitHub's own schema checks, such as a job without runs-on, are out of scope.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-423",
						Severity:    control.SeverityLow,
						Title:       "Workflow file is not valid",
						Description: "A file under `.github/workflows` cannot be parsed as a workflow by Plumber's own parser (an undefined YAML anchor, a tab-indented block, a duplicate key, a syntax error). GitHub shows a workflow file it cannot read as invalid on the Actions tab and does not run it, so whatever that workflow was meant to do, a test, a security scan, a release gate, never happens, and nothing else in the repository notices. Only a YAML parse failure is reported: a well-formed file GitHub still rejects on its own schema checks, such as a job without runs-on, is out of scope.",
						Remediation: "Open the Actions tab, read the error GitHub reports for the file, and fix it: define a YAML anchor in the same file before using it, or inline the block; GitHub Actions resolves anchors only within one file. Then confirm the workflow appears without the invalid-workflow banner.",
						Role:        control.RoleHygiene,
					},
				},
			},
		},
	}
}
