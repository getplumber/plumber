package project

import "github.com/getplumber/plumber/v1/internal/catalog"

func variables() catalog.Control {
	return catalog.Control{
		Name:        "project.variables",
		Description: "The CI/CD variables set in the project settings.",
		Issues: []catalog.Issue{
			{
				Code:        "GL-PROJECT-VARIABLES-1",
				OldCode:     "ISSUE-201",
				Setting:     "protected",
				Severity:    catalog.SeverityMedium,
				Title:       "CI/CD settings variable is not protected",
				Fix:         "protect the variable in Settings > CI/CD > Variables",
				OWASP:       catalog.OWASPPipelineAccess,
				CWE:         catalog.CWE732,
				Description: "A project CI/CD settings variable is not marked protected, so it is injected into pipelines running on unprotected branches. Anyone who can push to such a branch can exfiltrate its value.",
				Remediation: "Mark the variable protected in Settings > CI/CD > Variables so it is only exposed to pipelines on protected branches and tags.",
				Role:        catalog.RolePrivilege,
			},
			{
				Code:        "GL-PROJECT-VARIABLES-2",
				OldCode:     "ISSUE-202",
				Setting:     "masked",
				Severity:    catalog.SeverityMedium,
				Title:       "CI/CD settings variable is not masked",
				Fix:         "mask the variable in Settings > CI/CD > Variables",
				OWASP:       catalog.OWASPHygiene,
				CWE:         catalog.CWE532,
				Description: "A project CI/CD settings variable is not masked, so its value prints verbatim in every job log a project member can read.",
				Remediation: "Enable masking in Settings > CI/CD > Variables. GitLab requires a value of at least 8 characters; restructure the secret if it cannot be masked by length.",
				Role:        catalog.RolePrivilege,
			},
		},
	}
}
