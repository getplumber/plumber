# METADATA
# title: Every config must have a committed lockfile
# description: |
#   A mise config must keep lockfiles on, and its lockfile must be committed. The
#   input pairs each config with its lockfile. known is false when the lockfile,
#   or a config that may move it or turn it off, couldn't be read.
package mise.lockfile.committed

import data.mise.exempt
import data.mise.installs
import data.mise.pairing

# METADATA
# title: Lockfile missing
# entrypoint: true
# description: A config declares tools and its lockfile isn't committed (MISE-LOCKFILE-1).
deny contains {
	"code": "MISE-LOCKFILE-1",
	"file": config.path,
	"line": min([tool.line | some tool in tools]),
	"message": $"`{config.path}` declares tools, but its lockfile `{config.lockfile.path}` isn't committed.",
	"installs": installs.declared(config, tools),
} if {
	some config in _configs
	pairing.judged(config)
	not config.lockfile.path in {path | some path in input.lockfile_paths}
	tools := _tools(config.tools)
	tools != []
}

# METADATA
# title: Lockfiles turned off
# description: A config turns mise lockfiles off (MISE-LOCKFILE-2).
deny contains {
	"code": "MISE-LOCKFILE-2",
	"file": config.path,
	"line": by.line,
	"message": $"`{config.path}` turns mise lockfiles off with `lockfile = false`.",
	"installs": installs.declared(config, _tools(config.tools)),
} if {
	some config in _configs
	some by in pairing.turned_off(config.settings)
	by.path == config.path
}

# METADATA
# title: Lockfiles turned off by a parent
# description: |
#   A config inherits the setting from an exempted one, which has no finding of
#   its own (MISE-LOCKFILE-2).
deny contains {
	"code": "MISE-LOCKFILE-2",
	"file": config.path,
	"line": 0,
	"message": $"`{config.path}` inherits `lockfile = false` from `{by.path}`, so mise lockfiles are off.",
	"installs": installs.declared(config, _tools(config.tools)),
} if {
	some config in _configs
	some by in pairing.turned_off(config.settings)
	by.path != config.path
	exempt.path(input.config.exempt_paths, by.path)
}

_tools(declared) := [tool |
	some tool in declared
	not exempt.tool(input.config.exempt_packages, tool.name)
]

_configs contains config if {
	some config in input.configs
	not config.local
	not exempt.path(input.config.exempt_paths, config.path)
}
