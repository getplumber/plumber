package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Triggers struct {
	setting.Toggle

	UntrustedCacheWrites UntrustedCacheWrites `json:"untrusted_cache_writes"`
	DangerousTriggers    DangerousTriggers    `json:"dangerous_triggers"`
	UntrustedCheckout    UntrustedCheckout    `json:"untrusted_checkout"`
	UntrustedArtifacts   UntrustedArtifacts   `json:"untrusted_artifacts"`
}

type UntrustedCacheWrites struct {
	setting.Toggle

	ExemptWorkflows []string `json:"exempt_workflows,omitzero"`

	ExemptJobs []string `json:"exempt_jobs,omitzero"`
}

type DangerousTriggers struct {
	setting.Toggle
}

type UntrustedCheckout struct {
	setting.Toggle
}

type UntrustedArtifacts struct {
	setting.Toggle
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
