package workflow

import (
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type Run struct {
	setting.Toggle

	ScriptInjection   ScriptInjection           `json:"script_injection"`
	EnvInjection      EnvInjection              `json:"env_injection"`
	UnverifiedScripts setting.UnverifiedScripts `json:"unverified_scripts"`
}

type ScriptInjection struct {
	setting.Toggle
}

type EnvInjection struct {
	setting.Toggle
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
		UnverifiedScripts: setting.UnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
	}
}
