package project

import "github.com/getplumber/plumber/v1/internal/config/setting"

type SecurityPolicy struct {
	setting.Toggle

	Source SecurityPolicySource `json:"source"`
}

type SecurityPolicySource struct {
	setting.Toggle

	ExpectedProjectID *int `json:"expected_project_id,omitzero"`

	ExpectedProjectPath *string `json:"expected_project_path,omitzero"`
}

func defaultSecurityPolicy() SecurityPolicy {
	return SecurityPolicy{Enabled: true}
}
