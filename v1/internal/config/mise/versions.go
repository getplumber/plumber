package mise

import "github.com/getplumber/plumber/v1/internal/config/control"

type Versions struct {
	control.Toggle

	ForbiddenVersions ForbiddenVersions `json:"forbidden_versions"`
}

type ForbiddenVersions struct {
	control.Toggle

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

func versions() control.Control {
	return control.Control{
		Name:        "versions",
		Description: "The tool versions the mise configs ask for.",
		Issues: []control.Issue{
			{
				Code:        "MISE-VERSIONS-1",
				OldCode:     "ISSUE-1011",
				Setting:     "forbidden_versions",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool uses a forbidden version",
				Fix:         "write an exact version, run mise lock, and commit both files",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE494,
				Description: "A tool request in a mise config matches a pattern of `mise.versions.forbidden_versions.versions` (`latest`, `lts`, `stable`, `nightly`, `prefix:`, `system`, ...). The lockfile may still pin a version, but the next `mise lock --bump`, `mise upgrade` or regenerated lockfile moves it with no change in the config, so the version is never reviewed where people review it.",
				Remediation: "Write an exact version in the config (`terraform = \"1.9.8\"`), run `mise lock`, and commit both files, or list the tool in `mise.exempt_packages` if the exception is intentional.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-VERSIONS-2",
				OldCode:     "ISSUE-1012",
				Setting:     "forbidden_versions",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "mise: a tool version cannot be read statically",
				Fix:         "write the version as plain text in quotes, without a template",
				Description: "A tool request in a mise config is a template (`{{ env.NODE_VERSION }}`), is empty, or is not a quoted string (`node = 24`, which mise rejects). Plumber reads files and never runs mise, so it cannot tell which version is requested or check it against `mise.versions.forbidden_versions.versions`: it reports the request instead of passing it.",
				Remediation: "Write the version as a quoted literal (`node = \"24.11.1\"`), run `mise lock`, and commit both files. List the tool in `mise.exempt_packages` if the version has to come from the environment.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
