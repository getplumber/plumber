# METADATA
# title: Tool options must point at trusted URLs
# description: |
#   The options of a tool, in the config or in the backend its lock entry
#   records, can change where it is downloaded from. A tool that the tools check
#   reports is left out.
package mise.sources.options

import data.mise.sources.trust

# METADATA
# title: Tool option not trusted
# entrypoint: true
# description: |
#   An option of a trusted tool points its download at a URL that isn't
#   trusted (MISE-SOURCES-4).
deny contains {
	"code": "MISE-SOURCES-4",
	"file": config.path,
	"line": option.line,
	"message": $"Tool `{tool.name}` sets `{concat(".", option.path)}` to `{url}`, which isn't a trusted option.",
} if {
	some [config, tool] in trust.accepted
	some option in tool.options
	some url in _untrusted_option(option)
}

# METADATA
# title: Locked option not trusted
# description: |
#   The backend that a lock entry records carries such an option, and mise uses
#   it (MISE-SOURCES-4).
deny contains {
	"code": "MISE-SOURCES-4",
	"file": path,
	"line": backend.line,
	"message": $"`{backend.name}` is locked with `{setting}` set to `{url}`, which isn't a trusted option.",
} if {
	some [path, name] in trust.entries
	some backend in input.lockfile_sources[path].entries[name].backends
	some option in backend.options
	setting := concat(".", option.path)
	some url in _untrusted_option(option)
}

_untrusted_option(option) := {url |
	_chooses_source(option.path)
	some url in option.urls
	not trust.matches(input.config.trusted, url)
	not _ends_proxies(option.urls, url)
}

# METADATA
# title: End of a proxy list
# description: |
#   GOPROXY ends its list with `direct` or `off`. Neither is a URL, so only the
#   proxies before it are judged. Alone, it turns the proxy off.
_ends_proxies(urls, url) if {
	url in {"direct", "off"}
	some proxy in urls
	contains(proxy, "://")
}

_url_options := {"api_url", "endpoint", "url"}

_index_options := {
	"aube_args", "bun_args", "npm_args", "pipx_args",
	"pnpm_args", "registry_url", "source", "uvx_args",
}

_index_variables := {
	"GONOSUMDB", "GOPROXY", "GOSUMDB",
	"PIP_EXTRA_INDEX_URL", "PIP_INDEX_URL",
	"UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_INDEX_URL",
}

_chooses_source([name]) if name in (_url_options | _index_options)

_chooses_source([name]) if {
	regex.match(`^platforms?_[^_]+_.+_(api_url|endpoint|url)$`, name)
	not endswith(name, "_checksum_url")
}

_chooses_source(["indexes", "url"])

_chooses_source(["install_env", variable]) if variable in _index_variables

_chooses_source(["install_env", variable]) if regex.match(`(?i)^npm_config_(@.*:)?registry$`, variable)

_chooses_source([table, _, name]) if {
	table in {"platform", "platforms"}
	name in _url_options
}

_chooses_source([table, name]) if {
	regex.match(`^platforms?\.`, table)
	name in _url_options
}
