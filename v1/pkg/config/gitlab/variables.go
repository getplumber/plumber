package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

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
		Enabled: true,
	}
}

func variables() control.Control {
	return control.Control{
		Name:        "variables",
		Description: "The CI/CD variables set in the project settings.",
		Checks: []control.Check{
			{
				ID:          "CTRL-201",
				Name:        "protected",
				Title:       "CI/CD variables must be protected",
				Description: "Verifies that CI/CD settings variables are marked protected so they are not exposed to pipelines running on unprotected branches.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-201",
						Severity:    control.SeverityMedium,
						Title:       "CI/CD settings variable is not protected",
						Description: "A project CI/CD settings variable is not marked protected, so it is injected into pipelines running on unprotected branches. Anyone who can push to such a branch can exfiltrate its value.",
						Remediation: "Mark the variable protected in Settings > CI/CD > Variables so it is only exposed to pipelines on protected branches and tags.",
						Role:        control.RolePrivilege,
					},
				},
			},
			{
				ID:          "CTRL-202",
				Name:        "masked",
				Title:       "CI/CD variables must be masked",
				Description: "Verifies that CI/CD settings variables are masked so their values do not print in job logs.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-202",
						Severity:    control.SeverityMedium,
						Title:       "CI/CD settings variable is not masked",
						Description: "A project CI/CD settings variable is not masked, so its value prints verbatim in every job log a project member can read.",
						Remediation: "Enable masking in Settings > CI/CD > Variables. GitLab requires a value of at least 8 characters; restructure the secret if it cannot be masked by length.",
						Role:        control.RolePrivilege,
					},
				},
			},
		},
	}
}
