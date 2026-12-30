# METADATA
# title: Trusted tools
# description: |
#   Which tools are trusted, as the checks of the sources control read it.
package mise.sources.trust

import data.mise.tools

# METADATA
# title: Full names of a tool
# description: Its key when it names a backend, and the backends its lock entry records.
full_names(path, tool) := {tool.name | contains(tool.name, ":")} | {backend.name |
	some backend in input.lockfile_sources[path].entries[tool.entry].backends
}

# METADATA
# title: Tools whose source is judged
# description: |
#   The tools that the tools check trusts. It reports the others, so nothing
#   else is said of them. trusted_tools is null when that check is off: every
#   tool is judged then.
accepted contains [config, tool] if {
	some [config, tool] in tools.judged
	_accepts(full_names(config.lockfile.path, tool))
}

# METADATA
# title: Lock entries of those tools
# description: The path of the lockfile and the name of the entry.
entries contains [config.lockfile.path, tool.entry] if some [config, tool] in accepted

# METADATA
# title: Trusted value
# description: True when a pattern covers the value, whatever the case.
matches(patterns, value) if {
	some pattern in patterns
	glob.match(lower(pattern), null, lower(value))
}

_accepts(_) if is_null(input.config.trusted_tools)

_accepts(names) if {
	names != set()
	every name in names { matches(input.config.trusted_tools, name) }
}
