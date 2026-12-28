# METADATA
# title: Every tool must be locked
# description: |
#   A mise config must have a committed lockfile that locks each of its tools,
#   with the checksums, provenances and platforms the settings ask for. The
#   input pairs each config with its lockfile, and each tool with its entry
#   there: an empty entry when there is none. known is false when the lockfile,
#   or a config that may move it or turn it off, couldn't be read. Local
#   configs belong to one person, so their tools aren't judged: committing one
#   is the finding.
package mise.mise.lockfile

import data.mise.mise.exempt

# METADATA
# title: Lockfile missing
# entrypoint: true
# description: A config declares tools and its lockfile isn't committed (ISSUE-1001).
deny contains {
	"code": "ISSUE-1001",
	"file": config.path,
	"line": min([tool.line | some tool in tools]),
	"message": $"`{config.path}` declares tools, but its lockfile `{config.lockfile.path}` isn't committed.",
} if {
	some config in _locking
	not input.lockfiles[config.lockfile.path]
	tools := _judged(config.tools)
	tools != []
}

# METADATA
# title: Lockfiles turned off
# description: A config turns mise lockfiles off (ISSUE-1002).
deny contains {
	"code": "ISSUE-1002",
	"file": config.path,
	"line": by.line,
	"message": $"`{config.path}` turns mise lockfiles off with `lockfile = false`.",
} if {
	some config in _configs
	some by in _turned_off(config.settings)
	by.path == config.path
}

# METADATA
# title: Lockfiles turned off by a parent
# description: |
#   A config inherits the setting from an exempted one, which has no finding of
#   its own (ISSUE-1002).
deny contains {
	"code": "ISSUE-1002",
	"file": config.path,
	"line": 0,
	"message": $"`{config.path}` inherits `lockfile = false` from `{by.path}`, so mise lockfiles are off.",
} if {
	some config in _configs
	some by in _turned_off(config.settings)
	by.path != config.path
	exempt.path(input.config.exempt_paths, by.path)
}

# METADATA
# title: Tool not locked
# description: The lockfile has no entry for the version a tool asks for (ISSUE-1003).
deny contains {
	"code": "ISSUE-1003",
	"file": config.path,
	"line": tool.line,
	"message": _not_locked(config.lockfile.path, tool),
} if {
	some config in _locking
	input.lockfiles[config.lockfile.path]
	some tool in _judged(config.tools)
	tool.entry == ""
}

# METADATA
# title: Checksum missing
# description: A locked download has no checksum (ISSUE-1004).
deny contains {
	"code": "ISSUE-1004",
	"file": path,
	"line": platform.line,
	"message": $"{_named(entry)} is locked for `{platform.name}` without a checksum.",
} if {
	input.config.require_checksums
	some [path, entry] in _entries
	some platform in entry.platforms
	platform.url != ""
	platform.checksum == ""
}

# METADATA
# title: Provenance not trusted
# description: A locked download records a provenance that isn't trusted (ISSUE-1005).
deny contains {
	"code": "ISSUE-1005",
	"file": path,
	"line": platform.line,
	"message": $"{_named(entry)} is locked for `{platform.name}` with an untrusted provenance: {_list(untrusted)}.",
} if {
	some [path, entry] in _entries
	some platform in entry.platforms
	untrusted := [kind | some kind in platform.provenance; not kind in input.config.trusted_provenance]
	untrusted != []
}

# METADATA
# title: Provenance missing
# description: A download of a backend that must record its provenance has none (ISSUE-1006).
deny contains {
	"code": "ISSUE-1006",
	"file": path,
	"line": platform.line,
	"message": $"{_named(entry)} is locked for `{platform.name}` from `{entry.backend}` without provenance.",
} if {
	some [path, entry] in _entries
	some pattern in input.config.require_provenance
	glob.match(pattern, null, entry.backend)
	some platform in entry.platforms
	platform.url != ""
	platform.provenance == []
}

# METADATA
# title: Platform missing
# description: |
#   A tool that locks downloads leaves out required platforms (ISSUE-1007). A
#   platform its `os` leaves out, or that mise recorded as having no build,
#   isn't missing: `mise lock` never writes it.
deny contains {
	"code": "ISSUE-1007",
	"file": config.lockfile.path,
	"line": entry.line,
	"message": $"{_named(entry)} isn't locked for {_list(missing)}.",
} if {
	some config in _locking
	some tool in _judged(config.tools)
	entry := input.lockfiles[config.lockfile.path].entries[tool.entry]
	entry.platforms != []
	written := {platform.name | some platform in entry.platforms} | {name | some name in entry.unsupported_platforms}
	missing := [name |
		some name in input.config.required_platforms
		not name in written
		_installed_on(tool.os, name)
	]
	missing != []
}

# METADATA
# title: Lockfile format too old
# description: The lockfile format is older than the minimum (ISSUE-1008).
deny contains {
	"code": "ISSUE-1008",
	"file": config.lockfile.path,
	"line": lockfile.line,
	"message": $"The lockfile has format {lockfile.version}, older than the required format {minimum}.",
} if {
	minimum := input.config.minimum_lockfile_version
	some config in _locking
	lockfile := input.lockfiles[config.lockfile.path]
	lockfile.version < minimum
}

# METADATA
# title: Tool in .tool-versions
# description: |
#   asdf's file declares a tool that no mise config beside it does, and mise
#   never locks that file (ISSUE-1009). A repository with no mise config uses
#   asdf, so its files aren't in the input.
deny contains {
	"code": "ISSUE-1009",
	"file": file.path,
	"line": tool.line,
	"message": $"`{file.path}` declares `{tool.name}`, which mise reads but never locks.",
} if {
	some file in input.tool_versions
	file.known
	not exempt.path(input.config.exempt_paths, file.path)
	some tool in file.tools
	not file.declared[tool.mise_name]
	not exempt.tool(input.config.exempt_packages, tool.name)
}

# METADATA
# title: Nothing to verify
# description: |
#   A backend that downloads binaries has an entry with no platform, or with a
#   platform that has neither URL nor checksum (ISSUE-1018).
deny contains {
	"code": "ISSUE-1018",
	"file": path,
	"line": entry.line,
	"message": $"{_named(entry)} is locked from `{entry.backend}` with no platform, so no download URL or checksum.",
} if {
	input.config.require_checksums
	some [path, entry] in _entries
	entry.platforms == []
	split(entry.backend, ":")[0] in {"aqua", "github", "gitlab", "ubi", "http"}
}

deny contains {
	"code": "ISSUE-1018",
	"file": path,
	"line": platform.line,
	"message": $"{_named(entry)} is locked for `{platform.name}` with no download URL or checksum.",
} if {
	input.config.require_checksums
	some [path, entry] in _entries
	some platform in entry.platforms
	platform.url == ""
	platform.checksum == ""
}

# METADATA
# title: Local config committed
# description: A config meant for one person is committed (ISSUE-1019).
deny contains {
	"code": "ISSUE-1019",
	"file": path,
	"line": 0,
	"message": $"`{path}` is a mise local config, and it's committed: every clone and CI run loads it.",
} if {
	some path in input.local_configs
	not exempt.path(input.config.exempt_paths, path)
}

_local := {path | some path in input.local_configs}

_configs contains config if {
	some config in input.configs
	not config.path in _local
	not exempt.path(input.config.exempt_paths, config.path)
}

_locking contains config if {
	some config in _configs
	_turned_off(config.settings) == []
	config.lockfile.known
}

_turned_off(settings) := [by |
	some by in settings
	by.lockfile == false
]

_judged(tools) := [tool |
	some tool in tools
	not exempt.tool(input.config.exempt_packages, tool.name)
]

_entries contains [path, entry] if {
	some [path, name] in _used
	entry := input.lockfiles[path].entries[name]
}

_used contains [config.lockfile.path, tool.entry] if {
	some config in _locking
	some tool in _judged(config.tools)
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

_named(entry) := $"`{entry.name}` {entry.version}"

_list(names) := concat(" and ", [$"`{name}`" | some name in names])

_not_locked(path, tool) := $"Tool `{tool.name}` can't be matched to `{path}`: {_unreadable(tool)}." if {
	_unreadable(tool)
} else := $"Tool `{tool.name}` can't be matched to `{path}`: its format 0 records no specifiers." if {
	input.lockfiles[path].version < 1
} else := $"Tool `{tool.name}` = `{tool.request}` has no entry in `{path}`."

_unreadable(tool) := "the version isn't a quoted string, which mise rejects" if {
	tool.unquoted
} else := "the version is a template, which only mise can resolve" if {
	contains(tool.request, "{{")
} else := "it has no version" if {
	trim_space(tool.request) == ""
}
