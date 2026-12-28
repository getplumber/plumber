package github

import (
	"slices"

	"github.com/getplumber/plumber/v1/pkg/config/control"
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
		Name:        "protection",
		Description: "The protection of branches and tags in the project settings.",
		Issues:      slices.Concat(control.BranchesIssues(), control.TagsIssues()),
	}
}
