package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Protection struct {
	BranchMustBeProtected *BranchMustBeProtected `json:"branch_must_be_protected,omitzero"`
	TagMustBeProtected    *TagMustBeProtected    `json:"tag_must_be_protected,omitzero"`
}

type BranchMustBeProtected struct {
	control.Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	DefaultMustBeProtected bool `json:"default_must_be_protected"`

	AllowForcePush bool `json:"allow_force_push"`

	CodeOwnerApprovalRequired bool `json:"code_owner_approval_required"`

	MinMergeAccessLevel int `json:"min_merge_access_level"`

	MinPushAccessLevel int `json:"min_push_access_level"`
}

type TagMustBeProtected struct {
	control.Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	RequireCreationRestricted bool `json:"require_creation_restricted"`
}

func defaultProtection() Protection {
	return Protection{
		BranchMustBeProtected: &BranchMustBeProtected{
			Toggle: control.Toggle{Enabled: true},
			NamePatterns: []string{
				"main",
				"master",
				"release/*",
				"production",
				"dev",
			},
			DefaultMustBeProtected: true,
			MinMergeAccessLevel:    30,
			MinPushAccessLevel:     40,
		},
		TagMustBeProtected: &TagMustBeProtected{
			Toggle:                    control.Toggle{Enabled: true},
			NamePatterns:              []string{},
			RequireCreationRestricted: true,
		},
	}
}
