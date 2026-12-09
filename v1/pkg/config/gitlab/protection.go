package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Protection holds the protection controls.
type Protection struct {
	BranchMustBeProtected *BranchMustBeProtected `json:"branch_must_be_protected,omitzero"`
	TagMustBeProtected    *TagMustBeProtected    `json:"tag_must_be_protected,omitzero"`
}

// BranchMustBeProtected is the configuration of the control
// protection.branch_must_be_protected. Verifies that the analyzed branch is
// protected and that the protection settings are compliant: direct pushes and
// force pushes blocked, access levels tight enough, and code owner approval
// enforced where required.
type BranchMustBeProtected struct {
	control.Toggle

	// List of branch name patterns that must be protected; supports wildcards.
	NamePatterns []string `json:"name_patterns,omitzero"`

	// When true, also requires the project's default branch to be protected,
	// in addition to the name_patterns list.
	DefaultMustBeProtected bool `json:"default_must_be_protected"`

	// When false, force push must be disabled on protected branches.
	AllowForcePush bool `json:"allow_force_push"`

	// When true, code owner approval is required.
	CodeOwnerApprovalRequired bool `json:"code_owner_approval_required"`

	// Minimum access level required to merge (0 = No one, 30 = Developer, 40 =
	// Maintainer).
	MinMergeAccessLevel int `json:"min_merge_access_level"`

	// Minimum access level required to push (0 = No one, 30 = Developer, 40 =
	// Maintainer).
	MinPushAccessLevel int `json:"min_push_access_level"`
}

// TagMustBeProtected is the configuration of the control
// protection.tag_must_be_protected. Verifies that release tag patterns in use
// (configured ones and those workflows trigger on) are protected: tag updates
// and deletions blocked and tag creation restricted.
type TagMustBeProtected struct {
	control.Toggle

	// List of tag name patterns that must be protected; supports wildcards.
	// Empty or unset (the default): rules on all tags (a GitHub ruleset on
	// ~ALL, a GitLab protected tag `*`) with no exclusion must protect every
	// tag. Otherwise each pattern is checked on its own, once an existing tag
	// matches it or a workflow triggers on it. Workflow tag triggers never add
	// a pattern.
	NamePatterns []string `json:"name_patterns,omitzero"`

	// When true, tag creation must also be restricted, on top of tag updates
	// and deletions being blocked.
	RequireCreationRestricted bool `json:"require_creation_restricted"`
}

// defaultProtection returns the protection controls of the built-in default.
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
