# METADATA
# title: Locked downloads must come from trusted registries
# description: |
#   `mise install --locked` downloads the URLs that the lockfile records. A tool
#   that the tools check reports is left out.
package mise.sources.registries

import data.mise.sources.trust

# METADATA
# title: Locked URL not trusted
# entrypoint: true
# description: |
#   The lockfile records a download URL of a trusted tool that matches no
#   trusted registry (MISE-SOURCES-2).
deny contains {
	"code": "MISE-SOURCES-2",
	"file": path,
	"line": download.line,
	"message": $"`{download.name}` is locked for `{download.platform}` from `{url}`, which isn't a trusted registry.",
} if {
	some [path, download] in _downloads
	some url in _untrusted_urls(download)
}

_downloads contains [path, download] if {
	some [path, name] in trust.entries
	some download in input.lockfile_sources[path].entries[name].downloads
}

_downloads contains [path, download] if {
	some [path, _] in trust.entries
	some download in input.lockfile_sources[path].conda_packages
}

_untrusted_urls(download) := {url |
	some url in {download.url, download.url_api}
	url != ""
	not trust.matches(input.config.trusted, url)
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
	trust.matches(input.config.trusted, repository)
}
