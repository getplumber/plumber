package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Project holds the project controls.
type Project struct {
	MembersMustRespectQuota      *MembersMustRespectQuota      `json:"members_must_respect_quota,omitzero"`
	MustHaveSecurityPolicySource *MustHaveSecurityPolicySource `json:"must_have_security_policy_source,omitzero"`
}

// MembersMustRespectQuota is the configuration of the control
// project.members_must_respect_quota. Verifies that the number of project
// members with the Owner, Maintainer and Developer roles, and the total number
// of members, stay within the configured bounds.
type MembersMustRespectQuota struct {
	control.Toggle

	// Fewest members with the Owner role the project must have. Unset asserts
	// nothing.
	OwnerMin *int `json:"owner_min,omitzero"`

	// Most members with the Owner role the project may have. Unset asserts
	// nothing.
	OwnerMax *int `json:"owner_max,omitzero"`

	// Fewest members with the Maintainer role the project must have. Unset
	// asserts nothing.
	MaintainerMin *int `json:"maintainer_min,omitzero"`

	// Most members with the Maintainer role the project may have. Unset
	// asserts nothing.
	MaintainerMax *int `json:"maintainer_max,omitzero"`

	// Fewest members with the Developer role the project must have. Unset
	// asserts nothing.
	DeveloperMin *int `json:"developer_min,omitzero"`

	// Most members with the Developer role the project may have. Unset asserts
	// nothing.
	DeveloperMax *int `json:"developer_max,omitzero"`

	// Fewest members at any role the project must have, access-token bots
	// excluded. Unset asserts nothing.
	TotalMin *int `json:"total_min,omitzero"`

	// Most members at any role the project may have, access-token bots
	// excluded. Unset asserts nothing.
	TotalMax *int `json:"total_max,omitzero"`
}

// MustHaveSecurityPolicySource is the configuration of the control
// project.must_have_security_policy_source. Verifies that the project directly
// links the expected GitLab security policy project.
type MustHaveSecurityPolicySource struct {
	control.Toggle

	// Numeric GitLab project ID the linked security policy project must match;
	// unset requires only that some policy project is linked.
	ExpectedProjectID *int `json:"expected_project_id,omitzero"`

	// Full namespace/project path the linked security policy project must
	// match, compared case-insensitively; ignored when expected_project_id is
	// also set.
	ExpectedProjectPath *string `json:"expected_project_path,omitzero"`
}

// defaultProject returns the project controls of the built-in default.
func defaultProject() Project {
	return Project{
		MembersMustRespectQuota:      &MembersMustRespectQuota{},
		MustHaveSecurityPolicySource: &MustHaveSecurityPolicySource{},
	}
}
