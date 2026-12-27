# METADATA
# title: Tools must come from trusted sources
# description: |
#   A tool must be trusted, and so must every URL that decides where it is
#   downloaded from: the ones its lockfile records, a url_replacements entry and
#   the tool's own options. A tool's full names are its key when it names a
#   backend (`aqua:jqlang/jq`), and the backends its lock entry records, since
#   mise installs from those. A short name (`jq`) only has the latter.
package mise.mise.sources

import data.mise.mise.exempt
import data.mise.mise.pairing

# METADATA
# title: Tool not trusted
# entrypoint: true
# description: A tool has a full name that matches no trusted pattern (ISSUE-1013).
deny contains {
	"code": "ISSUE-1013",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` is `{name}`, which isn't a trusted tool.",
} if {
	some [config, tool] in _tools
	some name in _full_names(config.lockfile.path, tool)
	not _matches(input.config.trusted_tools, name)
}

# METADATA
# title: Tool of an unknown source
# description: |
#   Nothing records the backend of a short name, so the tool can't be trusted
#   (ISSUE-1013). A missing lock entry that the lockfile check reports, or a
#   file that the run lists as unread, isn't reported twice.
deny contains {
	"code": "ISSUE-1013",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` can't be traced to a backend: {_untraced(config.lockfile.path, tool.entry)}.",
} if {
	some [config, tool] in _tools
	_full_names(config.lockfile.path, tool) == set()
	not _reported(config, tool.entry)
}

# METADATA
# title: Locked URL not trusted
# description: |
#   The lockfile records a download URL of a trusted tool that matches no
#   trusted registry (ISSUE-1014). Left unchecked when the setting is absent.
deny contains {
	"code": "ISSUE-1014",
	"file": path,
	"line": download.line,
	"message": $"`{download.name}` is locked for `{download.platform}` from `{url}`, which isn't a trusted registry.",
} if {
	not is_null(input.config.trusted_registries)
	some [path, download] in _downloads
	some url in _untrusted_urls(download)
}

# METADATA
# title: URL replacement not trusted
# description: |
#   url_replacements sends downloads to a URL that isn't trusted (ISSUE-1015).
#   The lockfile keeps the original URL, so only the config shows it.
deny contains {
	"code": "ISSUE-1015",
	"file": config.path,
	"line": replacement.line,
	"message": $"Downloads from `{replacement.from}` are sent to `{replacement.to}`, which isn't a trusted replacement.",
} if {
	some config in _configs
	some replacement in config.url_replacements
	not _matches(input.config.trusted_replacement, replacement.to)
}

# METADATA
# title: Tool option not trusted
# description: |
#   An option of a trusted tool points its download at a URL that isn't
#   trusted (ISSUE-1016).
deny contains {
	"code": "ISSUE-1016",
	"file": config.path,
	"line": option.line,
	"message": $"Tool `{tool.name}` sets `{concat(".", option.path)}` to `{url}`, which isn't a trusted option.",
} if {
	some [config, tool] in _trusted
	some option in tool.options
	some url in _untrusted_option(option)
}

# METADATA
# title: Locked option not trusted
# description: |
#   The backend that a lock entry records carries such an option, and mise uses
#   it (ISSUE-1016).
deny contains {
	"code": "ISSUE-1016",
	"file": path,
	"line": backend.line,
	"message": $"`{backend.name}` is locked with `{setting}` set to `{url}`, which isn't a trusted option.",
} if {
	some [path, name] in _trusted_entries
	some backend in input.lockfiles[path].entries[name].backends
	some option in backend.options
	setting := concat(".", option.path)
	some url in _untrusted_option(option)
}

_configs contains config if {
	some config in input.configs
	not exempt.path(input.config.exempt_paths, config.path)
}

_tools contains [config, tool] if {
	some config in _configs
	some tool in config.tools
	not exempt.tool(input.config.exempt_packages, tool.name)
}

_full_names(path, tool) := {tool.name | contains(tool.name, ":")} | {backend.name |
	some backend in input.lockfiles[path].entries[tool.entry].backends
}

_trusted contains [config, tool] if {
	some [config, tool] in _tools
	names := _full_names(config.lockfile.path, tool)
	names != set()
	every name in names { _matches(input.config.trusted_tools, name) }
}

_trusted_entries contains [path, tool.entry] if {
	some [config, tool] in _trusted
	path := config.lockfile.path
}

_downloads contains [path, download] if {
	some [path, name] in _trusted_entries
	some download in input.lockfiles[path].entries[name].downloads
}

_downloads contains [path, download] if {
	some [path, _] in _trusted_entries
	some download in input.lockfiles[path].conda_packages
}

_matches(patterns, value) if {
	some pattern in patterns
	glob.match(lower(pattern), null, lower(value))
}

_untrusted_urls(download) := {url |
	some url in {download.url, download.url_api}
	url != ""
	not _matches(input.config.trusted_registries, url)
	not _api_judged(download, url)
}

# METADATA
# title: API address that needs no finding of its own
# description: |
#   mise records the forge's API address beside the URL. On the same host, the
#   finding about the URL covers both. GitHub's API is on another host, so it
#   passes when the repository it names is trusted.
_api_judged(download, url) if {
	url == download.url_api
	download.url != ""
	_trusted_api(lower(download.url), lower(url))
}

_trusted_api(url, api) if {
	contains(api, "/api/")
	split(api, "/")[2] == split(url, "/")[2]
}

_trusted_api(_, api) if {
	startswith(api, "https://api.github.com/repos/")
	repository := replace(api, "https://api.github.com/repos/", "https://github.com/")
	_matches(input.config.trusted_registries, repository)
}

_untrusted_option(option) := {url |
	_chooses_source(option.path)
	some url in option.urls
	not _matches(input.config.trusted_options, url)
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

_reported(config, "") if {
	input.config.lockfile
	not config.path in _local
	pairing.judged(config)
}

_reported(config, _) if config.lockfile.path in _unread

_reported(config, _) if {
	not config.lockfile.known
	_unread_judged
}

_local := {path | some path in input.local_configs}

_unread := {path | some path in input.unread}

_unread_judged if {
	some path in _unread
	not exempt.path(input.config.exempt_paths, path)
}

_untraced(path, "") := $"no entry in `{path}` records it"

_untraced(path, entry) := $"its entry in `{path}` records none" if entry != ""
