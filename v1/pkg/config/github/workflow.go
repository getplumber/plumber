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
