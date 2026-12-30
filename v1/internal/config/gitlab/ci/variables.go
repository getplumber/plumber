package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Variables struct {
	control.Toggle

	DebugTrace          DebugTrace          `json:"debug_trace"`
	OverriddenVariables OverriddenVariables `json:"overridden_variables"`
}

type DebugTrace struct {
	control.Toggle

	ForbiddenVariables []string `json:"forbidden_variables,omitzero"`
}

type OverriddenVariables struct {
	control.Toggle

	Variables []string `json:"variables,omitzero"`
}

func defaultVariables() Variables {
	return Variables{
		Enabled: true,
		DebugTrace: DebugTrace{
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

func variables() control.Control {
	return control.Control{
		Name:        "ci.variables",
		Description: "The variables the CI configuration sets.",
		Issues: append(control.DebugTraceIssues("GL-CI-VARIABLES-1"),
			control.Issue{
				Code:        "GL-CI-VARIABLES-2",
				OldCode:     "ISSUE-205",
				Setting:     "overridden_variables",
				Severity:    control.SeverityHigh,
				Title:       "Job variable overrides controlled variable",
				Fix:         "remove the variable from the file, and set it in the CI/CD settings",
				OWASP:       control.OWASPFlowControl,
				Description: "A CI/CD variable that should only be set in GitLab CI/CD Settings (as a protected or project-level variable) is redefined in the pipeline configuration. This can neutralize security scanners, disable protections, or alter intended behavior.",
				Remediation: "Remove the variable from .gitlab-ci.yml and set it in GitLab CI/CD Settings > Variables instead. Configure the list of controlled variables in .plumber.yaml under gitlab.ci.variables.overridden_variables.variables.",
				Role:        control.RoleGate,
			},
		),
	}
}
