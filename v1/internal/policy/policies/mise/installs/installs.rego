# METADATA
# title: Tools that mise installs
# description: |
#   What a finding says about the tools of a config, for the attack paths: the
#   folder where mise reads them, and the platforms they are for. A config that
#   needs MISE_ENV is left out, because nothing says that a job sets it. So are
#   a tool that mise doesn't download, or whose version it rejects, and a config
#   in locked mode, where mise fails when the lockfile can't verify a tool.
package mise.installs

import data.mise.request

# METADATA
# title: A tool of a config
# description: The tool as its config names it.
declared(config, tools) := [found |
	object.get(config, "environment", "") == ""
	not config.locked_mode
	some tool in tools
	_downloaded(tool)
	found := {"tool": tool.name, "source": tool.name, "project": config.project, "platforms": tool.platforms}
]

# METADATA
# title: A tool of a lockfile
# description: The tool as its entry names it, for each folder that uses the entry.
locked(entry, projects, platforms) := [found |
	some project in projects
	found := {"tool": entry.name, "source": entry.backend, "project": project, "platforms": platforms}
]

_downloaded(tool) if {
	not request.unreadable(tool)
	not regex.match(`^(path:|system$)`, tool.request)
}
