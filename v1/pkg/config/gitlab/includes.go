package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Includes struct {
	MustBeUpToDate              *MustBeUpToDate              `json:"must_be_up_to_date,omitzero"`
	MustNotUseForbiddenVersions *MustNotUseForbiddenVersions `json:"must_not_use_forbidden_versions,omitzero"`
}

type MustBeUpToDate struct {
	control.Toggle
}

type MustNotUseForbiddenVersions struct {
	control.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`

	DefaultBranchIsForbiddenVersion bool `json:"default_branch_is_forbidden_version"`
}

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
