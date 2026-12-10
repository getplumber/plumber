// Package mise holds the mise-en-place checks of .plumber.yaml and their
// configuration, one file per check. The checks read a repository's mise
// files, so they run on both providers.
package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Mise holds the mise-en-place checks. Each check runs when the block and its
// own enabled key are on.
type Mise struct {
	control.Toggle

	// Reports a repository with no mise config (ISSUE-1010). A .tool-versions
	// file alone doesn't count: it is asdf's file.
	Required bool `json:"required"`

	// Checks that every mise config has a committed, up to date lockfile with
	// checksums.
	Lockfile Lockfile `json:"lockfile,omitzero"`

	// Checks that no tool request uses a forbidden version.
	Versions Versions `json:"versions,omitzero"`

	// Checks where tools are fetched from: their backend, the settings that
	// redirect fetching, and the tool options that change the download
	// location.
	Sources Sources `json:"sources,omitzero"`

	// Checks that every mise project declares the required tasks.
	Tasks Tasks `json:"tasks,omitzero"`

	// Tool keys exempted from every mise check, globs allowed (such as
	// aqua:my-org/*).
	ExemptPackages []string `json:"exempt_packages,omitzero"`

	// Repository paths whose mise files are not checked, globs with / as
	// separator (such as examples/**).
	ExemptPaths []string `json:"exempt_paths,omitzero"`
}

// Default returns the mise-en-place checks of the built-in default, the
// values of defaultConfig/.plumber.yaml in the old CLI: the block is off, so
// no check runs until a configuration turns it on. Each call returns new
// values, so a caller can change them.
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
