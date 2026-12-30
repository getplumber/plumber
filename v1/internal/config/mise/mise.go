// Package mise holds the mise settings and their defaults.
package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Mise struct {
	setting.Toggle

	Config Config `json:"config"`

	Lockfile Lockfile `json:"lockfile"`

	Versions Versions `json:"versions"`

	Sources Sources `json:"sources"`

	Tasks Tasks `json:"tasks"`

	ExemptPackages []string `json:"exempt_packages"`

	ExemptPaths []string `json:"exempt_paths"`
}

func Default() *Mise {
	return &Mise{
		Config:         defaultConfig(),
		Lockfile:       defaultLockfile(),
		Versions:       defaultVersions(),
		Sources:        defaultSources(),
		Tasks:          defaultTasks(),
		ExemptPackages: []string{},
		ExemptPaths:    []string{},
	}
}
