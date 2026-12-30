package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Versions struct {
	setting.Toggle

	ForbiddenVersions ForbiddenVersions `json:"forbidden_versions"`
}

type ForbiddenVersions struct {
	setting.Toggle

	Versions []string `json:"versions"`
}

func defaultVersions() Versions {
	return Versions{
		Enabled: true,
		ForbiddenVersions: ForbiddenVersions{
			Enabled: true,
			Versions: []string{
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
		},
	}
}
