# METADATA
# title: Every tool must be locked
# description: |
#   The lockfile of a config must have an entry for each of its tools, matched on
#   the version the tool asks for. A config with no lockfile is the finding of the
#   committed check. mise never locks the tools of asdf's .tool-versions.
package mise.lockfile.locked_tools

import data.mise.exempt
import data.mise.installs
import data.mise.pairing
import data.mise.request
import data.mise.tools

# METADATA
# title: Tool not locked
# entrypoint: true
# description: The lockfile has no entry for the version a tool asks for (MISE-LOCKFILE-3).
deny contains {
	"code": "MISE-LOCKFILE-3",
	"file": config.path,
	"line": tool.line,
	"message": _not_locked(config.lockfile.path, tool),
	"installs": installs.declared(config, [tool]),
} if {
	some [config, tool] in tools.judged
	pairing.judged(config)
	input.lockfile_versions[config.lockfile.path]
	not tool.locked
}

# METADATA
# title: Tool in .tool-versions
# description: |
#   asdf's file declares a tool that no mise config beside it does, and mise
#   never locks that file (MISE-LOCKFILE-4). A repository with no mise config uses
#   asdf, so its files aren't in the input.
deny contains {
	"code": "MISE-LOCKFILE-4",
	"file": file.path,
	"line": tool.line,
	"message": $"`{file.path}` declares `{tool.name}`, which mise reads but never locks.",
	"installs": installs.declared(file, [tool]),
} if {
	some file in input.tool_versions
	file.known
	not exempt.path(input.config.exempt_paths, file.path)
	some tool in file.tools
	not file.declared[tool.mise_name]
	not exempt.tool(input.config.exempt_packages, tool.name)
}

_not_locked(path, tool) := $"Tool `{tool.name}` can't be matched to `{path}`: {request.unreadable(tool)}." if {
	request.unreadable(tool)
} else := $"Tool `{tool.name}` can't be matched to `{path}`: its format 0 records no specifiers." if {
	input.lockfile_versions[path] < 1
} else := $"Tool `{tool.name}` = `{tool.request}` has no entry in `{path}`."
