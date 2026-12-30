package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func variables() catalog.Control {
	return catalog.Control{
		Name:        "ci.variables",
		Description: "The variables the CI configuration sets.",
		Issues: append(catalog.DebugTraceIssues("GL-CI-VARIABLES-1"),
			catalog.Issue{
				Code:        "GL-CI-VARIABLES-2",
				OldCode:     "ISSUE-205",
				Setting:     "overridden_variables",
				Severity:    catalog.SeverityHigh,
				Title:       "Job variable overrides controlled variable",
				Fix:         "remove the variable from the file, and set it in the CI/CD settings",
				OWASP:       catalog.OWASPFlowControl,
				Description: "A CI/CD variable that should only be set in GitLab CI/CD Settings (as a protected or project-level variable) is redefined in the pipeline configuration. This can neutralize security scanners, disable protections, or alter intended behavior.",
				Remediation: "Remove the variable from .gitlab-ci.yml and set it in GitLab CI/CD Settings > Variables instead. Configure the list of controlled variables in .plumber.yaml under gitlab.ci.variables.overridden_variables.variables.",
				Role:        catalog.RoleGate,
			},
		),
	}
}
