package project

import "github.com/getplumber/plumber/v1/internal/catalog"

func members() catalog.Control {
	return catalog.Control{
		Name:        "project.members",
		Description: "The members of the project.",
		Issues: []catalog.Issue{
			{
				Code:        "GL-PROJECT-MEMBERS-1",
				OldCode:     "ISSUE-507",
				Setting:     "quota",
				Severity:    catalog.SeverityMedium,
				Convention:  true,
				Title:       "Project member count is outside its role quota",
				Fix:         "review the roles of the members in the settings of the project",
				OWASP:       catalog.OWASPAccessManagement,
				Description: "The number of members holding a role in the project (Owner, Maintainer, Developer, or the total) is above the configured maximum or below the configured minimum, so access to the project is wider or thinner than the policy allows.",
				Remediation: "Review the project's members in Settings > Members: remove or downgrade members of a role that is over its quota, or add members of a role that is under it, so each role count falls within the configured bounds.",
				Role:        catalog.RoleHygiene,
			},
		},
	}
}
