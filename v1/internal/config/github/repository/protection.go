package repository

import (
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type Protection struct {
	setting.Toggle

	Branches ProtectedBranches `json:"branches"`
	Tags     ProtectedTags     `json:"tags"`
}

type ProtectedBranches struct {
	setting.Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	DefaultMustBeProtected bool `json:"default_must_be_protected"`

	AllowForcePush bool `json:"allow_force_push"`

	CodeOwnerApprovalRequired bool `json:"code_owner_approval_required"`
}

type ProtectedTags struct {
	setting.Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	RequireCreationRestricted bool `json:"require_creation_restricted"`
}

func defaultProtection() Protection {
	return Protection{
		Enabled: true,
		Branches: ProtectedBranches{
			Enabled: true,
			NamePatterns: []string{
				"main",
				"master",
				"release/*",
				"production",
				"dev",
			},
			DefaultMustBeProtected: true,
		},
		Tags: ProtectedTags{
			Enabled:                   true,
			NamePatterns:              []string{},
			RequireCreationRestricted: true,
		},
	}
}
