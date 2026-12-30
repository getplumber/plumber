package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Variables struct {
	setting.Toggle

	DebugTrace          setting.DebugTrace  `json:"debug_trace"`
	OverriddenVariables OverriddenVariables `json:"overridden_variables"`
}

type OverriddenVariables struct {
	setting.Toggle

	Variables []string `json:"variables,omitzero"`
}

func defaultVariables() Variables {
	return Variables{
		Enabled: true,
		DebugTrace: setting.DebugTrace{
			Enabled:            true,
			ForbiddenVariables: []string{"CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"},
		},
		OverriddenVariables: OverriddenVariables{
			Enabled: true,
			Variables: []string{
				"SECURE_ANALYZERS_PREFIX",
				"SAST_DISABLED",
				"SAST_EXCLUDED_PATHS",
				"SAST_EXCLUDED_ANALYZERS",
				"SECRET_DETECTION_DISABLED",
				"SECRET_DETECTION_EXCLUDED_PATHS",
				"CONTAINER_SCANNING_DISABLED",
				"DAST_DISABLED",
				"DEPENDENCY_SCANNING_DISABLED",
				"LICENSE_SCANNING_DISABLED",
			},
		},
	}
}
