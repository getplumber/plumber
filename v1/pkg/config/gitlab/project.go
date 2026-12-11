package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Project struct {
	control.Toggle

	MemberQuota          MemberQuota          `json:"member_quota"`
	SecurityPolicySource SecurityPolicySource `json:"security_policy_source"`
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

type SecurityPolicySource struct {
	control.Toggle

	ExpectedProjectID *int `json:"expected_project_id,omitzero"`

	ExpectedProjectPath *string `json:"expected_project_path,omitzero"`
}

func defaultProject() Project {
	return Project{
		Enabled: true,
	}
}

func project() control.Control {
	return control.Control{
		Name:        "project",
		Description: "The members of the project and its security policy project.",
		Checks: []control.Check{
			{
				ID:          "CTRL-507",
				Name:        "member_quota",
				Title:       "Number of project members must respect a quota",
				Description: "Verifies that the number of project members with the Owner, Maintainer and Developer roles, and the total number of members, stay within the configured bounds.",
				Issues: []control.Issue{
					{
						Code:        "ISSUE-507",
						Severity:    control.SeverityMedium,
						Title:       "Project member count is outside its role quota",
						Description: "The number of members holding a role in the project (Owner, Maintainer, Developer, or the total) is above the configured maximum or below the configured minimum, so access to the project is wider or thinner than the policy allows.",
						Remediation: "Review the project's members in Settings > Members: remove or downgrade members of a role that is over its quota, or add members of a role that is under it, so each role count falls within the configured bounds.",
						Role:        control.RoleHygiene,
					},
				},
			},
			{
				ID:           "CTRL-601",
				Name:         "security_policy_source",
				Title:        "Project must have a security policy source",
				Description:  "Verifies that the project directly links the expected GitLab security policy project.",
				RequiresTier: control.TierUltimate,
				Issues: []control.Issue{
					{
						Code:        "ISSUE-601",
						Severity:    control.SeverityCritical,
						Title:       "Missing security policy source on project",
						Description: "The project does not directly link the expected GitLab security policy project (none is linked, or a different one than the configured expectation). This checks the project's own link only, so a security policy source inherited from a parent group is not detected.",
						Remediation: "Link the expected security policy project in Settings > Security & Compliance > Policies (or set it via the API). If your policies are enforced at a parent group and inherited, this project-scoped check will not see them, so link at the project level too or turn this check off. Security policies require GitLab Ultimate.",
						Role:        control.RoleGate,
					},
				},
			},
		},
	}
}
