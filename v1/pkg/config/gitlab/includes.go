package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Includes struct {
	control.Toggle

	Outdated          OutdatedIncludes  `json:"outdated"`
	ForbiddenVersions ForbiddenVersions `json:"forbidden_versions"`
}

type OutdatedIncludes struct {
	control.Toggle
}

type ForbiddenVersions struct {
	control.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`

	DefaultBranchIsForbiddenVersion bool `json:"default_branch_is_forbidden_version"`
}

func defaultIncludes() Includes {
	return Includes{
		Enabled: true,
		Outdated: OutdatedIncludes{
			Enabled: true,
		},
		ForbiddenVersions: ForbiddenVersions{
			Enabled: true,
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
