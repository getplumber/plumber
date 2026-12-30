package workflow

import (
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type Run struct {
	setting.Toggle

	ScriptInjection   ScriptInjection   `json:"script_injection"`
	EnvInjection      EnvInjection      `json:"env_injection"`
	UnverifiedScripts UnverifiedScripts `json:"unverified_scripts"`
}

type ScriptInjection struct {
	setting.Toggle
}

type EnvInjection struct {
	setting.Toggle
}

type UnverifiedScripts struct {
	setting.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

func defaultRun() Run {
	return Run{
		Enabled: true,
		ScriptInjection: ScriptInjection{
			Enabled: true,
		},
		EnvInjection: EnvInjection{
			Enabled: true,
		},
		UnverifiedScripts: UnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
	}
}
