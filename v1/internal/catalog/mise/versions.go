package mise

import "github.com/getplumber/plumber/v1/internal/catalog"

func versions() catalog.Control {
	return catalog.Control{
		Name:        "versions",
		Description: "The tool versions the mise configs ask for.",
		Issues: []catalog.Issue{
			{
				Code:        "MISE-VERSIONS-1",
				OldCode:     "ISSUE-1011",
				Setting:     "forbidden_versions",
				Severity:    catalog.SeverityHigh,
				Title:       "mise: a tool uses a forbidden version",
				Fix:         "write an exact version, run mise lock, and commit both files",
				OWASP:       catalog.OWASPDependencyChain,
				CWE:         catalog.CWE494,
				Description: "A tool request in a mise config matches a pattern of `mise.versions.forbidden_versions.versions` (`latest`, `lts`, `stable`, `nightly`, `prefix:`, `system`, ...). The lockfile may still pin a version, but the next `mise lock --bump`, `mise upgrade` or regenerated lockfile moves it with no change in the config, so the version is never reviewed where people review it.",
				Remediation: "Write an exact version in the config (`terraform = \"1.9.8\"`), run `mise lock`, and commit both files, or list the tool in `mise.exempt_packages` if the exception is intentional.",
				Role:        catalog.RoleHygiene,
			},
			{
				Code:        "MISE-VERSIONS-2",
				OldCode:     "ISSUE-1012",
				Setting:     "forbidden_versions",
				Severity:    catalog.SeverityHigh,
				Convention:  true,
				Title:       "mise: a tool version cannot be read statically",
				Fix:         "write the version as plain text in quotes, without a template",
				Description: "A tool request in a mise config is a template (`{{ env.NODE_VERSION }}`), is empty, or is not a quoted string (`node = 24`, which mise rejects). Plumber reads files and never runs mise, so it cannot tell which version is requested or check it against `mise.versions.forbidden_versions.versions`: it reports the request instead of passing it.",
				Remediation: "Write the version as a quoted literal (`node = \"24.11.1\"`), run `mise lock`, and commit both files. List the tool in `mise.exempt_packages` if the version has to come from the environment.",
				Role:        catalog.RoleHygiene,
			},
		},
	}
}
