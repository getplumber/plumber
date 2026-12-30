package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Triggers struct {
	control.Toggle

	UntrustedCacheWrites UntrustedCacheWrites `json:"untrusted_cache_writes"`
	DangerousTriggers    DangerousTriggers    `json:"dangerous_triggers"`
	UntrustedCheckout    UntrustedCheckout    `json:"untrusted_checkout"`
	UntrustedArtifacts   UntrustedArtifacts   `json:"untrusted_artifacts"`
}

type UntrustedCacheWrites struct {
	control.Toggle

	ExemptWorkflows []string `json:"exempt_workflows,omitzero"`

	ExemptJobs []string `json:"exempt_jobs,omitzero"`
}

type DangerousTriggers struct {
	control.Toggle
}

type UntrustedCheckout struct {
	control.Toggle
}

type UntrustedArtifacts struct {
	control.Toggle
}

func defaultTriggers() Triggers {
	return Triggers{
		Enabled: true,
		UntrustedCacheWrites: UntrustedCacheWrites{
			Enabled:         true,
			ExemptWorkflows: []string{},
			ExemptJobs:      []string{},
		},
		DangerousTriggers: DangerousTriggers{
			Enabled: true,
		},
		UntrustedCheckout: UntrustedCheckout{
			Enabled: true,
		},
		UntrustedArtifacts: UntrustedArtifacts{
			Enabled: true,
		},
	}
}

func triggers() control.Control {
	return control.Control{
		Name:        "workflow.triggers",
		Description: "What the events that start the workflows let untrusted code do.",
		Issues: []control.Issue{
			{
				Code:        "GH-WORKFLOW-TRIGGERS-1",
				OldCode:     "ISSUE-705",
				Setting:     "untrusted_cache_writes",
				Severity:    control.SeverityHigh,
				Title:       "Untrusted trigger granted cache write",
				Fix:         "set cache-mode: read for these events",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE349,
				Description: "A job runs on an event GitHub restricts to read-only cache access (pull_request_target, issue_comment, workflow_run and every other event that runs on the default branch, apart from push, workflow_dispatch, repository_dispatch, delete, registry_package, page_build and schedule), and its `cache-mode:` (on the job or its workflow) is `write` or `write-only`. GitHub isolates caches by ref, and a run restores caches from its own ref and from the default branch. The explicit grant lifts GitHub's read-only default, so code running in that job (a comment body, a pull request's head, an upstream run's artifact) can create or overwrite caches that every default-branch run restores, including release and publish jobs.",
				Remediation: "Set `cache-mode: read` on the job (or the workflow) for these events, and keep the cache maintained by a trusted workflow, for example one triggered by `push` on the default branch. If the job must write the cache and runs no untrusted code, list it under `github.workflow.triggers.untrusted_cache_writes.exempt_jobs` or its workflow under `github.workflow.triggers.untrusted_cache_writes.exempt_workflows` to accept the risk.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPoisonedCache,
			},
			{
				Code:        "GH-WORKFLOW-TRIGGERS-2",
				OldCode:     "ISSUE-802",
				Setting:     "dangerous_triggers",
				Severity:    control.SeverityCritical,
				Title:       "Dangerous workflow trigger",
				Fix:         "use pull_request, which gives no secret to a fork",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE829,
				Description: "A GitHub Actions job is reachable via a trigger that runs with the base repository's secrets while being influenceable by an unprivileged caller (`workflow_run`, `issue_comment`, `pull_request_review`, `pull_request_review_comment`, `discussion`, `discussion_comment`, `gollum`, `fork`) AND it checks out fork-controlled code. The `pull_request_target` case is owned by GH-WORKFLOW-TRIGGERS-3 (pull-request-target-with-head-checkout). This is the same exploit class as the March 2025 tj-actions/changed-files supply-chain compromise (CVE-2025-30066).",
				Remediation: "Prefer the standard `pull_request` trigger unless access to base-repo secrets is strictly required. If a secret-bearing trigger is necessary, never check out fork content and never render github.event.* / github.head_ref into shell commands. For `workflow_run`, keep the job restricted to non-secret-bearing steps.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPRTarget,
			},
			{
				Code:        "GH-WORKFLOW-TRIGGERS-3",
				OldCode:     "ISSUE-804",
				Setting:     "untrusted_checkout",
				Severity:    control.SeverityCritical,
				Title:       "pull_request_target workflow explicitly checks out the PR head",
				Fix:         "use pull_request, or don't check out the code of the pull request",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE829,
				Description: "A workflow triggered by `pull_request_target` calls `actions/checkout` with an explicit `ref:` pointing at the pull request's head (e.g. `github.event.pull_request.head.sha`, `github.head_ref`). This is the exact pattern behind the March 2025 tj-actions/changed-files compromise (CVE-2025-30066): the workflow has access to the base repository's secrets AND it executes code controlled by the PR author. Any shell step that runs after the checkout is a direct path to secret exfiltration. Unlike the broader dangerous-triggers check (GH-WORKFLOW-TRIGGERS-2) which flags the trigger itself, this rule flags the actual exploitable combination.",
				Remediation: "Either switch to the standard `pull_request` event (runs in the fork's context, no base-repo secrets), or remove the explicit `ref:` input so `actions/checkout` falls back to the base repository's SHA. If cross-context code must be examined, split the job: a small pull_request_target job gathers metadata, then hands off to a separate pull_request workflow that executes the fork code.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPRTarget,
			},
			{
				Code:        "GH-WORKFLOW-TRIGGERS-4",
				Setting:     "untrusted_artifacts",
				Severity:    control.SeverityCritical,
				Title:       "Files of a fork's run executed with the repository's rights",
				Fix:         "read these files as data, in a folder of their own, and never run them",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE829,
				Description: "A job started by `workflow_run` downloads files that a pull request's run uploaded, and a later step runs them. A pull request from a fork can change the workflow that uploads these files, so its author chooses what is in them. The job that downloads them runs on the default branch, with the secrets and the token of the repository. Files extracted at the root of the workspace can also replace the repository's own scripts and `package.json`.",
				Remediation: "Treat the downloaded files as data: extract them in a folder of their own, such as `path: ${{ runner.temp }}/artifact`, check what you read from them, and never run them. Run the pull request's code in the `pull_request` workflow, which has no secrets. If the job is only for the repository's own branches, add `if: github.event.workflow_run.head_repository.full_name == github.repository` to it.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPRTarget,
			},
		},
	}
}
