package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Project struct {
	MembersMustRespectQuota      *MembersMustRespectQuota      `json:"members_must_respect_quota,omitzero"`
	MustHaveSecurityPolicySource *MustHaveSecurityPolicySource `json:"must_have_security_policy_source,omitzero"`
}

type MembersMustRespectQuota struct {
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

type MustHaveSecurityPolicySource struct {
	control.Toggle

	ExpectedProjectID *int `json:"expected_project_id,omitzero"`

	ExpectedProjectPath *string `json:"expected_project_path,omitzero"`
}

func defaultProject() Project {
	return Project{
		MembersMustRespectQuota:      &MembersMustRespectQuota{},
		MustHaveSecurityPolicySource: &MustHaveSecurityPolicySource{},
	}
}
