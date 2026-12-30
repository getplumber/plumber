package project

import "github.com/getplumber/plumber/v1/internal/config/control"

type Variables struct {
	control.Toggle

	Protected ProtectedVariables `json:"protected"`
	Masked    MaskedVariables    `json:"masked"`
}

type ProtectedVariables struct {
	control.Toggle
}

type MaskedVariables struct {
	control.Toggle
}

func defaultVariables() Variables {
	return Variables{
		Enabled:   true,
		Protected: ProtectedVariables{Enabled: true},
	}
}

func variables() control.Control {
	return control.Control{
		Name:        "project.variables",
		Description: "The CI/CD variables set in the project settings.",
		Issues: []control.Issue{
			{
				Code:        "GL-PROJECT-VARIABLES-1",
				OldCode:     "ISSUE-201",
				Setting:     "protected",
				Severity:    control.SeverityMedium,
				Title:       "CI/CD settings variable is not protected",
				Fix:         "protect the variable in Settings > CI/CD > Variables",
				OWASP:       control.OWASPPipelineAccess,
				CWE:         control.CWE732,
				Description: "A project CI/CD settings variable is not marked protected, so it is injected into pipelines running on unprotected branches. Anyone who can push to such a branch can exfiltrate its value.",
				Remediation: "Mark the variable protected in Settings > CI/CD > Variables so it is only exposed to pipelines on protected branches and tags.",
				Role:        control.RolePrivilege,
			},
			{
				Code:        "GL-PROJECT-VARIABLES-2",
				OldCode:     "ISSUE-202",
				Setting:     "masked",
				Severity:    control.SeverityMedium,
				Title:       "CI/CD settings variable is not masked",
				Fix:         "mask the variable in Settings > CI/CD > Variables",
				OWASP:       control.OWASPHygiene,
				CWE:         control.CWE532,
				Description: "A project CI/CD settings variable is not masked, so its value prints verbatim in every job log a project member can read.",
				Remediation: "Enable masking in Settings > CI/CD > Variables. GitLab requires a value of at least 8 characters; restructure the secret if it cannot be masked by length.",
				Role:        control.RolePrivilege,
			},
		},
	}
}
