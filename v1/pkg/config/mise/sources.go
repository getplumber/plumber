package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Sources struct {
	control.Toggle

	TrustedTools []string `json:"trusted_tools,omitzero"`

	TrustedRegistries *[]string `json:"trusted_registries,omitzero"`

	TrustedReplacement []string `json:"trusted_replacement,omitzero"`

	TrustedOptions []string `json:"trusted_options,omitzero"`
}

func defaultSources() Sources {
	return Sources{}
}

func sources() control.Check {
	return control.Check{
		ID:          miseID,
		Name:        "sources",
		Title:       "mise tools must come from trusted sources",
		Description: "Where tools are fetched from, through their backend, the settings that redirect fetching, and the tool options that change the download location.",
		Issues: []control.Issue{
			{
				Code:        "ISSUE-1013",
				Severity:    control.SeverityHigh,
				Title:       "mise: a tool is not trusted",
				Description: "A tool in a mise config matches no pattern of `mise.sources.trusted_tools`. The pattern is matched against the tool's full mise name: its key when it names a backend (`aqua:jqlang/jq`, `github:org/repo`), or the backend its `mise.lock` entry records for a shorthand (`terraform`). The backend decides where mise downloads the tool from and how it verifies it. A shorthand with no lock entry can't be traced to a backend, so it is reported too.",
				Remediation: "Install the tool from a trusted backend (for example `aqua:` or a core tool), add it to `mise.sources.trusted_tools` once you have reviewed it, or list it in `mise.exempt_packages`.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "ISSUE-1014",
				Severity:    control.SeverityHigh,
				Title:       "mise: a locked download URL is not a trusted registry",
				Description: "A platform entry of `mise.lock` records a download `url` that matches no pattern of `mise.sources.trusted_registries`. That is the URL `mise install --locked` downloads, so a change to `mise.lock` alone can point a trusted tool at any host. Checked only when `mise.sources.trusted_registries` is set.",
				Remediation: "Run `mise lock` from a trusted source so the lockfile records its URL, or add the registry to `mise.sources.trusted_registries` once you operate or trust it.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "ISSUE-1015",
				Severity:    control.SeverityHigh,
				Title:       "mise: a URL replacement is not trusted",
				Description: "A mise config sets `[settings] url_replacements`, and a replacement URL matches no pattern of `mise.sources.trusted_replacement`. mise sends the download to the replacement first, while `mise.lock` keeps the original URL, so the lockfile alone does not show where tools come from.",
				Remediation: "Remove the replacement, or add its URL to `mise.sources.trusted_replacement` once you operate or trust the host.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "ISSUE-1016",
				Severity:    control.SeverityMedium,
				Title:       "mise: a tool option sets an untrusted URL",
				Description: "A trusted tool sets an option that changes where it is downloaded from, to a URL that matches no pattern of `mise.sources.trusted_options`: `api_url` (a GitHub or GitLab server), `url` or `platforms.<platform>.url` (the asset itself), or a pip index (`registry_url`, `indexes`, `pipx_args`, `uvx_args`, `install_env`).",
				Remediation: "Remove the option so the backend fetches from its own source, add the URL to `mise.sources.trusted_options` if you operate it (a GitHub Enterprise server, an internal mirror), or list the tool in `mise.exempt_packages` once reviewed.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
