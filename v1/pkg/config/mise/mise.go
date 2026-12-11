package mise

import (
	"slices"

	"github.com/getplumber/plumber/v1/pkg/config/control"
)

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

func Control() control.Control {
	return control.Control{
		Name:        "mise",
		Description: "The mise files of the repository: lockfiles, versions, sources and tasks.",
		Issues: slices.Concat(
			lockfile(),
			versions(),
			sources(),
			tasks(),
			presence(),
		),
	}
}

func presence() []control.Issue {
	return []control.Issue{
		{
			Code:        "ISSUE-1010",
			Setting:     "required",
			Severity:    control.SeverityMedium,
			Title:       "mise: the repository has no mise config",
			Description: "`mise.required` is set, and the repository commits no mise config outside `mise.exempt_paths` (a `.tool-versions` file alone does not count). The tools CI installs are then not declared, locked or checked with mise.",
			Remediation: "Declare the tools CI uses in a `mise.toml`, run `mise lock`, and commit both files. Remove `mise.required` if this repository does not use mise.",
			Role:        control.RoleHygiene,
		},
	}
}
