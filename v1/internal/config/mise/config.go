package mise

import "github.com/getplumber/plumber/v1/internal/config/control"

type Config struct {
	control.Toggle

	Required control.Toggle `json:"required"`

	LocalFiles control.Toggle `json:"local_files"`
}

func defaultConfig() Config {
	return Config{Enabled: true, LocalFiles: control.Toggle{Enabled: true}}
}

func config() control.Control {
	return control.Control{
		Name:        "config",
		Description: "The mise configs of the repository: having one, and committing no local config.",
		Issues: []control.Issue{
			{
				Code:        "MISE-CONFIG-1",
				OldCode:     "ISSUE-1010",
				Setting:     "required",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "mise: the repository has no mise config",
				Fix:         "declare the tools in mise.toml, run mise lock, and commit both files",
				Description: "`mise.config.required` is on, and the repository commits no mise config outside `mise.exempt_paths` (a `.tool-versions` file alone does not count). The tools CI installs are then not declared, locked or checked with mise.",
				Remediation: "Declare the tools CI uses in a `mise.toml`, run `mise lock`, and commit both files. Turn `mise.config.required` off if this repository does not use mise.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-CONFIG-2",
				OldCode:     "ISSUE-1019",
				Setting:     "local_files",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "mise: a local config is committed",
				Fix:         "move what CI needs to mise.toml, and remove the local config from git",
				Description: "A mise local config (`mise.local.toml`, `mise.<env>.local.toml`, `config.local.toml` or a `conf.d/*.local.toml` fragment) is committed to the repository. mise loads it on every clone, CI included, so its tools, settings and environment apply to everyone. A local config is meant for one machine and must not be committed (https://mise.jdx.dev/glossary.html#mise-local-toml), and a reviewer reading `mise.toml` does not see what it adds.",
				Remediation: "Move what CI needs into `mise.toml` and lock it with `mise lock`, delete the local config from the repository (`git rm --cached`), and add `*.local.toml` to `.gitignore`.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
