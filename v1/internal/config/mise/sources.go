package mise

import "github.com/getplumber/plumber/v1/internal/config/control"

type Sources struct {
	control.Toggle

	Tools Trust `json:"tools"`

	Registries Trust `json:"registries"`

	Replacements Trust `json:"replacements"`

	Options Trust `json:"options"`
}

type Trust struct {
	control.Toggle

	Trusted []string `json:"trusted"`
}

func defaultSources() Sources {
	return Sources{
		Enabled:      true,
		Tools:        Trust{Trusted: []string{}},
		Registries:   Trust{Trusted: []string{}},
		Replacements: Trust{Trusted: []string{}},
		Options:      Trust{Trusted: []string{}},
	}
}

func sources() control.Control {
	return control.Control{
		Name:        "sources",
		Description: "Where mise downloads the tools from.",
		Issues: []control.Issue{
			{
				Code:        "MISE-SOURCES-1",
				OldCode:     "ISSUE-1013",
				Setting:     "tools",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "mise: a tool is not trusted",
				Fix:         "install the tool from a trusted backend, or add it to the trusted tools",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A tool in a mise config matches no pattern of `mise.sources.tools.trusted`. The pattern is matched against the tool's full mise name: its key when it names a backend (`aqua:jqlang/jq`, `github:org/repo`), and the backend its `mise.lock` entry records, which is the only one a shorthand (`terraform`) has. The backend decides where mise downloads the tool from and how it verifies it. A shorthand with no lock entry can't be traced to a backend, so it is reported too.",
				Remediation: "Install the tool from a trusted backend (for example `aqua:` or a core tool), add it to `mise.sources.tools.trusted` once you have reviewed it, or list it in `mise.exempt_packages`.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-SOURCES-2",
				OldCode:     "ISSUE-1014",
				Setting:     "registries",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "mise: a locked download URL is not a trusted registry",
				Fix:         "lock the tool from a trusted source, or add this registry to the trusted ones",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A platform entry of `mise.lock` records a download URL (`url`, `url_api`, or the `url` of an additional artifact or a conda package) that matches no pattern of `mise.sources.registries.trusted`. That is what `mise install --locked` downloads, so a change to `mise.lock` alone can point a trusted tool at any host. A tool that `mise.sources.tools` reports is left out.",
				Remediation: "Run `mise lock` from a trusted source so the lockfile records its URL, or add the registry to `mise.sources.registries.trusted` once you operate or trust it.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-SOURCES-3",
				OldCode:     "ISSUE-1015",
				Setting:     "replacements",
				Severity:    control.SeverityHigh,
				Convention:  true,
				Title:       "mise: a URL replacement is not trusted",
				Fix:         "remove the replacement, or add its URL to the trusted ones",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A mise config sets `[settings] url_replacements`, and a replacement URL matches no pattern of `mise.sources.replacements.trusted`. mise sends the download to the replacement first, while `mise.lock` keeps the original URL, so the lockfile alone does not show where tools come from.",
				Remediation: "Remove the replacement, or add its URL to `mise.sources.replacements.trusted` once you operate or trust the host.",
				Role:        control.RoleHygiene,
			},
			{
				Code:        "MISE-SOURCES-4",
				OldCode:     "ISSUE-1016",
				Setting:     "options",
				Severity:    control.SeverityMedium,
				Convention:  true,
				Title:       "mise: a tool option sets an untrusted URL",
				Fix:         "remove the option, or add its URL to the trusted ones",
				OWASP:       control.OWASPDependencyChain,
				CWE:         control.CWE829,
				Description: "A tool that `mise.sources.tools` does not report sets an option that changes where it is downloaded from, to a URL that matches no pattern of `mise.sources.options.trusted`: `api_url` or `endpoint` (the server), `url` or `platforms.<platform>.url` (the asset itself), or a package index (`registry_url`, `source`, `indexes`, `install_env`, or the arguments of pipx, uv, npm, pnpm, bun and aube).",
				Remediation: "Remove the option so the backend fetches from its own source, add the URL to `mise.sources.options.trusted` if you operate it (a GitHub Enterprise server, an internal mirror), or list the tool in `mise.exempt_packages` once reviewed.",
				Role:        control.RoleHygiene,
			},
		},
	}
}
