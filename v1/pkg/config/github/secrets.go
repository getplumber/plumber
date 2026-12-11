package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Secrets struct {
	control.Toggle

	PersistedCredentials PersistedCredentials `json:"persisted_credentials"`
	InheritedSecrets     InheritedSecrets     `json:"inherited_secrets"`
	ExportedContext      ExportedContext      `json:"exported_context"`
}

type PersistedCredentials struct {
	control.Toggle
}

type InheritedSecrets struct {
	control.Toggle
}

type ExportedContext struct {
	control.Toggle
}

func defaultSecrets() Secrets {
	return Secrets{
		Enabled: true,
		PersistedCredentials: PersistedCredentials{
			Enabled: true,
		},
		InheritedSecrets: InheritedSecrets{
			Enabled: true,
		},
		ExportedContext: ExportedContext{
			Enabled: true,
		},
	}
}
