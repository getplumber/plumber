package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Versions struct {
	control.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`
}

func defaultVersions() Versions {
	return Versions{
		Enabled: true,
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

func versions() control.Check {
	return control.Check{
		ID:          miseID,
		Name:        "versions",
		Title:       "mise tools must not use forbidden versions",
		Description: "No tool request uses a forbidden version.",
		Issues: []control.Issue{
			{
				Code:        "ISSUE-1011",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool uses a forbidden version",
				Description: "A tool request in a mise config matches a pattern of `mise.versions.forbidden_versions` (`latest`, `lts`, `stable`, `nightly`, `prefix:`, `system`, ...). The lockfile may still pin a version, but the next `mise lock --bump`, `mise upgrade` or regenerated lockfile moves it with no change in the config, so the version is never reviewed where people review it.",
				Remediation: "Write an exact version in the config (`terraform = \"1.9.8\"`), run `mise lock`, and commit both files, or list the tool in `mise.exempt_packages` if the exception is intentional.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "ISSUE-1012",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool version cannot be read statically",
				Description: "A tool request in a mise config is a template (`{{ env.NODE_VERSION }}`), is empty, or is not a quoted string (`node = 24`, which mise rejects). Plumber reads files and never runs mise, so it cannot tell which version is requested or check it against `mise.versions.forbidden_versions`: it reports the request instead of passing it.",
				Remediation: "Write the version as a quoted literal (`node = \"24.11.1\"`), run `mise lock`, and commit both files. List the tool in `mise.exempt_packages` if the version has to come from the environment.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
