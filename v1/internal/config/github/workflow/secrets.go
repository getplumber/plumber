package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Secrets struct {
	setting.Toggle

	InheritedSecrets     InheritedSecrets     `json:"inherited_secrets"`
	PersistedCredentials PersistedCredentials `json:"persisted_credentials"`
	ExportedContext      ExportedContext      `json:"exported_context"`
}

type InheritedSecrets struct {
	setting.Toggle
}

type PersistedCredentials struct {
	setting.Toggle
}

type ExportedContext struct {
	setting.Toggle
}

func defaultSecrets() Secrets {
	return Secrets{
		Enabled: true,
		InheritedSecrets: InheritedSecrets{
			Enabled: true,
		},
		PersistedCredentials: PersistedCredentials{
			Enabled: true,
		},
		ExportedContext: ExportedContext{
			Enabled: true,
		},
	}
}
