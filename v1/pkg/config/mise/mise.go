package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

const miseID = "CTRL-1001"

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
		Checks: []control.Check{
			lockfile(),
			versions(),
			sources(),
			tasks(),
			presence(),
		},
	}
}

func presence() control.Check {
	return control.Check{
		ID:          miseID,
		Name:        "presence",
		Title:       "Repositories must use mise",
		Description: "Verifies that the repository has a mise config, when `mise.required` is on.",
		Issues: []control.Issue{
			{
				Code:        "ISSUE-1010",
				Severity:    control.SeverityMedium,
				Title:       "mise: the repository has no mise config",
				Description: "`mise.required` is set, and the repository commits no mise config outside `mise.exempt_paths` (a `.tool-versions` file alone does not count). The tools CI installs are then not declared, locked or checked with mise.",
				Remediation: "Declare the tools CI uses in a `mise.toml`, run `mise lock`, and commit both files. Remove `mise.required` if this repository does not use mise.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
