# METADATA
# title: Every required platform must be locked
# description: |
#   A tool that locks a download per platform must have one for each platform of
#   required that it is installed on.
package mise.lockfile.platforms

import data.mise.lockfile.entries

# METADATA
# title: Platform missing
# entrypoint: true
# description: |
#   A tool that locks downloads leaves out required platforms (MISE-LOCKFILE-9). A
#   platform its `os` leaves out, or that mise recorded as having no build,
#   isn't missing: `mise lock` never writes it.
deny contains {
	"code": "MISE-LOCKFILE-9",
	"file": config.lockfile.path,
	"line": entry.line,
	"message": $"{entries.named(entry)} isn't locked for {entries.names(missing)}.",
} if {
	some [config, tool] in entries.installed
	entry := input.lockfile_entries[config.lockfile.path][tool.entry]
	entry.platforms != []
	written := {platform.name | some platform in entry.platforms} | {name | some name in entry.unsupported_platforms}
	missing := [name |
		some name in input.config.required
		not name in written
		_installed_on(tool.os, name)
	]
	missing != []
}

_installed_on([], _)

_installed_on(selectors, platform) if {
	parts := split(platform, "-")
	some selector in selectors
	selector.name in {parts[0], _family(parts[0])}
	selector.arch in {"", parts[1]}
}

_family("windows") := "windows"

_family(name) := "unix" if name != "windows"
