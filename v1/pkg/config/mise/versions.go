package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Versions struct {
	control.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`
}

func defaultVersions() Versions {
	return Versions{
		Toggle: control.Toggle{Enabled: true},
		ForbiddenVersions: []string{
			"latest",
			"lts",
			"lts/*",
			"lts-*",
			"stable",
			"nightly",
			"beta",
			"branch:*",
			"path:*",
			"system",
			"sub-*",
			"prefix:*",
		},
	}
}
