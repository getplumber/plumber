package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Versions is the configuration of the check mise.versions: no tool request
// uses a forbidden version.
type Versions struct {
	control.Toggle

	// Version requests a tool must not use, globs allowed (such as latest or
	// lts/*).
	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`
}

// defaultVersions returns the versions check of the built-in default.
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
