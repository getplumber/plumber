# METADATA
# title: Lock entries in use
# description: |
#   The entries of the lockfiles that a judged tool uses, as the checks of the
#   lockfile control read them. The input gives each tool the name of its entry,
#   empty when it has none.
package mise.lockfile.entries

import data.mise.pairing
import data.mise.tools

# METADATA
# title: Judged tools
# description: The tools that must be locked, with their config.
installed contains [config, tool] if {
	some [config, tool] in tools.judged
	pairing.judged(config)
}

# METADATA
# title: Entries of the judged tools
# description: Each entry once, with the path of its lockfile.
locked contains [path, entry] if {
	some [path, name] in _used
	entry := input.lockfile_entries[path][name]
}

_used contains [config.lockfile.path, tool.entry] if some [config, tool] in installed

# METADATA
# title: Folders of an entry
# description: The folders of the configs that use the entry, except those that need MISE_ENV or lock.
projects(path, entry) := {config.project |
	some [config, tool] in installed
	config.lockfile.path == path
	input.lockfile_entries[path][tool.entry] == entry
	config.environment == ""
	not config.locked_mode
}

# METADATA
# title: Entry in a message
# description: The name and the version of an entry.
named(entry) := $"`{entry.name}` {entry.version}"

# METADATA
# title: Names in a message
# description: The names in backquotes, joined with "and".
names(list) := concat(" and ", [$"`{name}`" | some name in list])
