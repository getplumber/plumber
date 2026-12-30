package project

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/config/control"
)

type Protection struct {
	control.Toggle

	Branches ProtectedBranches `json:"branches"`
	Tags     ProtectedTags     `json:"tags"`
}

type ProtectedBranches struct {
	control.Toggle

	NamePatterns []string `json:"name_patterns,omitzero"`

	DefaultMustBeProtected bool `json:"default_must_be_protected"`

	AllowForcePush bool `json:"allow_force_push"`

	CodeOwnerApprovalRequired bool `json:"code_owner_approval_required"`

	MinMergeAccessLevel int `json:"min_merge_access_level"`

	MinPushAccessLevel int `json:"min_push_access_level"`
}

type ProtectedTags struct {
	control.Toggle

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
			MinMergeAccessLevel:    30,
			MinPushAccessLevel:     40,
		},
		Tags: ProtectedTags{
			Enabled:                   true,
			NamePatterns:              []string{},
			RequireCreationRestricted: true,
		},
	}
}

func protection() control.Control {
	return control.Control{
		Name:        "project.protection",
		Description: "The protection of branches and tags in the project settings.",
		Issues:      slices.Concat(control.BranchesIssues("GL-PROJECT-PROTECTION-1", "GL-PROJECT-PROTECTION-2"), control.TagsIssues("GL-PROJECT-PROTECTION-3")),
	}
}
