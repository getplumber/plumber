package repository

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
		Name:        "repository.protection",
		Description: "The protection of branches and tags in the repository settings.",
		Issues: slices.Concat(
			control.BranchesIssues("GH-REPOSITORY-PROTECTION-1", "GH-REPOSITORY-PROTECTION-2"),
			control.TagsIssues("GH-REPOSITORY-PROTECTION-3"),
		),
	}
}
