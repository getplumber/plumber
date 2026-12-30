package project

import "github.com/getplumber/plumber/v1/internal/config/control"

type Members struct {
	control.Toggle

	Quota MemberQuota `json:"quota"`
}

type MemberQuota struct {
	control.Toggle

	OwnerMin *int `json:"owner_min,omitzero"`

	OwnerMax *int `json:"owner_max,omitzero"`

	MaintainerMin *int `json:"maintainer_min,omitzero"`

	MaintainerMax *int `json:"maintainer_max,omitzero"`

	DeveloperMin *int `json:"developer_min,omitzero"`

	DeveloperMax *int `json:"developer_max,omitzero"`

	TotalMin *int `json:"total_min,omitzero"`

	TotalMax *int `json:"total_max,omitzero"`
}

func defaultMembers() Members {
	return Members{Enabled: true}
}

func members() control.Control {
	return control.Control{
		Name:        "project.members",
		Description: "The members of the project.",
		Issues: []control.Issue{
			{
				Code:        "GL-PROJECT-MEMBERS-1",
				OldCode:     "ISSUE-507",
				Setting:     "quota",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "Project member count is outside its role quota",
				Fix:         "review the roles of the members in the settings of the project",
				OWASP:       control.OWASPAccessManagement,
				Description: "The number of members holding a role in the project (Owner, Maintainer, Developer, or the total) is above the configured maximum or below the configured minimum, so access to the project is wider or thinner than the policy allows.",
				Remediation: "Review the project's members in Settings > Members: remove or downgrade members of a role that is over its quota, or add members of a role that is under it, so each role count falls within the configured bounds.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
