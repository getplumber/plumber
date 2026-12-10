package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Workflow holds the workflow controls.
type Workflow struct {
	MustNotInjectUserInputInScripts         *MustNotInjectUserInputInScripts         `json:"must_not_inject_user_input_in_scripts,omitzero"`
	MustNotWriteUntrustedContentToGitHubEnv *MustNotWriteUntrustedContentToGitHubEnv `json:"must_not_write_untrusted_content_to_github_env,omitzero"`
	MustNotUseDangerousTriggers             *MustNotUseDangerousTriggers             `json:"must_not_use_dangerous_triggers,omitzero"`
	PullRequestTargetMustNotCheckoutHead    *PullRequestTargetMustNotCheckoutHead    `json:"pull_request_target_must_not_checkout_head,omitzero"`
	UntrustedTriggersMustNotWriteCache      *UntrustedTriggersMustNotWriteCache      `json:"untrusted_triggers_must_not_write_cache,omitzero"`
	MustDeclarePermissions                  *MustDeclarePermissions                  `json:"must_declare_permissions,omitzero"`
	MustNotGrantPermissionsWriteAll         *MustNotGrantPermissionsWriteAll         `json:"must_not_grant_permissions_write_all,omitzero"`
	MustIncludeRequiredActions              *MustIncludeRequiredActions              `json:"must_include_required_actions,omitzero"`
	MustBeValid                             *MustBeValid                             `json:"must_be_valid,omitzero"`
}

// MustNotInjectUserInputInScripts is the configuration of the control
// workflow.must_not_inject_user_input_in_scripts. Detects workflow run scripts
// that inline user-controlled template expressions directly, letting
// attacker-controlled values break out and execute commands.
type MustNotInjectUserInputInScripts struct {
	control.Toggle
}

// MustNotWriteUntrustedContentToGitHubEnv is the configuration of the control
// workflow.must_not_write_untrusted_content_to_github_env. Detects workflows
// that write user-controlled content to GITHUB_ENV or GITHUB_PATH, letting an
// attacker override variables or hijack later steps.
type MustNotWriteUntrustedContentToGitHubEnv struct {
	control.Toggle
}

// MustNotUseDangerousTriggers is the configuration of the control
// workflow.must_not_use_dangerous_triggers. Detects workflows reachable via a
// trigger that runs with base-repository secrets while being influenceable by
// an unprivileged caller, combined with checking out fork-controlled code.
type MustNotUseDangerousTriggers struct {
	control.Toggle
}

// PullRequestTargetMustNotCheckoutHead is the configuration of the control
// workflow.pull_request_target_must_not_checkout_head. Detects
// pull_request_target workflows that explicitly check out the pull request
// head, combining access to base-repo secrets with PR-author-controlled code.
type PullRequestTargetMustNotCheckoutHead struct {
	control.Toggle
}

// UntrustedTriggersMustNotWriteCache is the configuration of the control
// workflow.untrusted_triggers_must_not_write_cache. Flags jobs granted cache
// write (cache-mode: write or write-only) on an event GitHub restricts to
// read-only cache access, such as pull_request_target, issue_comment or
// workflow_run: code in such a run can poison the caches default-branch runs
// restore. Exempted workflows and jobs are listed as accepted risk.
type UntrustedTriggersMustNotWriteCache struct {
	control.Toggle

	// List of glob patterns matched against the workflow file name, such as
	// triage.yml; every job of a matching workflow is accepted risk: skipped
	// by the check and listed in the output.
	ExemptWorkflows []string `json:"exempt_workflows,omitzero"`

	// List of glob patterns matched against the namespaced job name
	// (<workflow>/<job>), such as triage/label; a matching job is accepted
	// risk: skipped by the check and listed in the output.
	ExemptJobs []string `json:"exempt_jobs,omitzero"`
}

// MustDeclarePermissions is the configuration of the control
// workflow.must_declare_permissions. Verifies that workflows declare an
// explicit permissions block instead of falling back to the repository's
// default GITHUB_TOKEN permissions.
type MustDeclarePermissions struct {
	control.Toggle
}

// MustNotGrantPermissionsWriteAll is the configuration of the control
// workflow.must_not_grant_permissions_write_all. Detects workflow permissions
// blocks that grant write-all, giving the GITHUB_TOKEN write access to every
// API scope.
type MustNotGrantPermissionsWriteAll struct {
	control.Toggle
}

// MustIncludeRequiredActions is the configuration of the control
// workflow.must_include_required_actions. Verifies that every action or
// reusable workflow declared as required in the configuration is actually
// referenced by the project's workflows.
type MustIncludeRequiredActions struct {
	control.Toggle

	// Human-readable boolean expression defining required actions or reusable
	// workflows; each entry is an owner/repo[/path] prefix matched
	// ref-agnostically. Mutually exclusive with required_groups.
	Required string `json:"required,omitzero"`

	// Required actions or reusable workflows in DNF form: outer array is OR,
	// inner array is AND. Mutually exclusive with required.
	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

// MustBeValid is the configuration of the control workflow.must_be_valid.
// Verifies that every workflow file under .github/workflows can be parsed as
// YAML; GitHub shows a file it cannot read as invalid and does not run it, so
// that workflow silently does nothing. GitHub's own schema checks, such as a
// job without runs-on, are out of scope.
type MustBeValid struct {
	control.Toggle
}

// defaultWorkflow returns the workflow controls of the built-in default.
func defaultWorkflow() Workflow {
	return Workflow{
		MustNotInjectUserInputInScripts: &MustNotInjectUserInputInScripts{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotWriteUntrustedContentToGitHubEnv: &MustNotWriteUntrustedContentToGitHubEnv{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotUseDangerousTriggers: &MustNotUseDangerousTriggers{
			Toggle: control.Toggle{Enabled: true},
		},
		PullRequestTargetMustNotCheckoutHead: &PullRequestTargetMustNotCheckoutHead{
			Toggle: control.Toggle{Enabled: true},
		},
		UntrustedTriggersMustNotWriteCache: &UntrustedTriggersMustNotWriteCache{
			Toggle:          control.Toggle{Enabled: true},
			ExemptWorkflows: []string{},
			ExemptJobs:      []string{},
		},
		MustDeclarePermissions: &MustDeclarePermissions{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotGrantPermissionsWriteAll: &MustNotGrantPermissionsWriteAll{
			Toggle: control.Toggle{Enabled: true},
		},
		MustIncludeRequiredActions: &MustIncludeRequiredActions{
			RequiredGroups: [][]string{},
		},
		MustBeValid: &MustBeValid{
			Toggle: control.Toggle{Enabled: true},
		},
	}
}
