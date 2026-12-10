package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Mise struct {
	control.Toggle

	Required bool `json:"required"`

	Lockfile Lockfile `json:"lockfile,omitzero"`

	Versions Versions `json:"versions,omitzero"`

	Sources Sources `json:"sources,omitzero"`

	Tasks Tasks `json:"tasks,omitzero"`

	ExemptPackages []string `json:"exempt_packages,omitzero"`

	ExemptPaths []string `json:"exempt_paths,omitzero"`
}

func Default() *Mise {
	return &Mise{
		Lockfile:       defaultLockfile(),
		Versions:       defaultVersions(),
		Sources:        defaultSources(),
		Tasks:          defaultTasks(),
		ExemptPackages: []string{},
		ExemptPaths:    []string{},
	}
}
