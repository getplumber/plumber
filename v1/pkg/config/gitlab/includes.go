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

func includes() control.Control {
	return control.Control{
		Name:        "includes",
		Description: "The versions of the templates and components the pipeline includes.",
		Issues: []control.Issue{
			{
				Code:        "ISSUE-403",
				Setting:     "outdated",
				Severity:    control.SeverityLow,
				Title:       "Outdated template",
				Description: "An included CI/CD component or template is not using the latest available version. Outdated versions may miss security patches, bug fixes, or improvements.",
				Remediation: "Update the include to use the latest version. Check the component/template repository for the latest release and update the version reference in your .gitlab-ci.yml.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "ISSUE-404",
				Setting:     "forbidden_versions",
				Severity:    control.SeverityMedium,
				Title:       "Forbidden include version",
				Description: "An included CI/CD component or template uses a version that is explicitly forbidden (e.g., a mutable branch reference like 'main' instead of a tagged version).",
				Remediation: "Replace the forbidden version with an authorized version format. Use semantic version tags (e.g., '1.2.3' or '~latest') instead of branch names or mutable references as configured in .plumber.yaml.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryMutableDependency,
			},
		},
	}
}
