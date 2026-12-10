package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Includes holds the includes controls.
type Includes struct {
	MustBeUpToDate              *MustBeUpToDate              `json:"must_be_up_to_date,omitzero"`
	MustNotUseForbiddenVersions *MustNotUseForbiddenVersions `json:"must_not_use_forbidden_versions,omitzero"`
}

// MustBeUpToDate is the configuration of the control
// includes.must_be_up_to_date. Verifies that included CI/CD components and
// templates use the latest available version.
type MustBeUpToDate struct {
	control.Toggle
}

// MustNotUseForbiddenVersions is the configuration of the control
// includes.must_not_use_forbidden_versions. Flags included CI/CD components
// and templates that use a version forbidden by the configuration, such as a
// mutable branch reference.
type MustNotUseForbiddenVersions struct {
	control.Toggle

	// List of version patterns considered forbidden, such as latest, main, or
	// HEAD.
	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`

	// Adds the project's default branch to the forbidden versions list; set
	// false to allow includes pinned to it.
	DefaultBranchIsForbiddenVersion bool `json:"default_branch_is_forbidden_version"`
}

// defaultIncludes returns the includes controls of the built-in default.
func defaultIncludes() Includes {
	return Includes{
		MustBeUpToDate: &MustBeUpToDate{
			Toggle: control.Toggle{Enabled: true},
		},
		MustNotUseForbiddenVersions: &MustNotUseForbiddenVersions{
			Toggle: control.Toggle{Enabled: true},
			ForbiddenVersions: []string{
				"latest",
				"~latest",
				"main",
				"master",
				"HEAD",
			},
			DefaultBranchIsForbiddenVersion: true,
		},
	}
}
