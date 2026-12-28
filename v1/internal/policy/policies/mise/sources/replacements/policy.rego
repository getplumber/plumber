# METADATA
# title: URL replacements must be trusted
# description: |
#   url_replacements sends downloads elsewhere, while the lockfile keeps the
#   original URL. Only the config shows it.
package mise.sources.replacements

import data.mise.exempt
import data.mise.sources.trust

# METADATA
# title: URL replacement not trusted
# entrypoint: true
# description: |
#   url_replacements sends downloads to a URL that isn't trusted (MISE-SOURCES-3).
#   The lockfile keeps the original URL, so only the config shows it.
deny contains {
	"code": "MISE-SOURCES-3",
	"file": config.path,
	"line": replacement.line,
	"message": $"Downloads from `{replacement.from}` are sent to `{replacement.to}`, which isn't a trusted replacement.",
} if {
	some config in input.configs
	not exempt.path(input.config.exempt_paths, config.path)
	some replacement in config.url_replacements
	not trust.matches(input.config.trusted, replacement.to)
}
