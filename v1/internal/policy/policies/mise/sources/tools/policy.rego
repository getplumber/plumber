# METADATA
# title: Tools must be trusted
# description: |
#   A tool's full names are its key when it names a backend (`aqua:jqlang/jq`),
#   and the backends its lock entry records, since mise installs from those. A
#   short name (`jq`) only has the latter.
package mise.sources.tools

import data.mise.exempt
import data.mise.pairing
import data.mise.sources.trust
import data.mise.tools

# METADATA
# title: Tool not trusted
# entrypoint: true
# description: A tool has a full name that matches no trusted pattern (MISE-SOURCES-1).
deny contains {
	"code": "MISE-SOURCES-1",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` is `{name}`, which isn't a trusted tool.",
} if {
	some [config, tool] in tools.judged
	some name in trust.full_names(config.lockfile.path, tool)
	not trust.matches(input.config.trusted_tools, name)
}

# METADATA
# title: Tool of an unknown source
# description: |
#   Nothing records the backend of a short name, so the tool can't be trusted
#   (MISE-SOURCES-1). A missing lockfile or lock entry that a running check of
#   the lockfile control reports, or a file that the run lists as unread, isn't reported twice.
deny contains {
	"code": "MISE-SOURCES-1",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` can't be traced to a backend: {_untraced(config.lockfile.path, tool.entry)}.",
} if {
	some [config, tool] in tools.judged
	trust.full_names(config.lockfile.path, tool) == set()
	not _reported(config, tool.entry)
}

_reported(config, "") if {
	"lockfile.committed" in input.running
	pairing.judged(config)
	not input.lockfile_sources[config.lockfile.path]
}

_reported(config, "") if {
	"lockfile.locked_tools" in input.running
	pairing.judged(config)
	input.lockfile_sources[config.lockfile.path]
}

_reported(config, _) if config.lockfile.path in _unread

_reported(config, _) if {
	not config.lockfile.known
	_unread_judged
}

_unread := {path | some path in input.unread}

_unread_judged if {
	some path in _unread
	not exempt.path(input.config.exempt_paths, path)
}

_untraced(path, "") := $"no entry in `{path}` records it"

_untraced(path, entry) := $"its entry in `{path}` records none" if entry != ""
