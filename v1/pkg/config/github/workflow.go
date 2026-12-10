package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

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

type MustNotInjectUserInputInScripts struct {
	control.Toggle
}

type MustNotWriteUntrustedContentToGitHubEnv struct {
	control.Toggle
}

type MustNotUseDangerousTriggers struct {
	control.Toggle
}

type PullRequestTargetMustNotCheckoutHead struct {
	control.Toggle
}

type UntrustedTriggersMustNotWriteCache struct {
	control.Toggle

	ExemptWorkflows []string `json:"exempt_workflows,omitzero"`

	ExemptJobs []string `json:"exempt_jobs,omitzero"`
}

type MustDeclarePermissions struct {
	control.Toggle
}

type MustNotGrantPermissionsWriteAll struct {
	control.Toggle
}

type MustIncludeRequiredActions struct {
	control.Toggle

	Required string `json:"required,omitzero"`

	RequiredGroups [][]string `json:"required_groups,omitzero"`
}

type MustBeValid struct {
	control.Toggle
}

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
