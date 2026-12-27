# METADATA
# title: No tool may use a forbidden version
# description: |
#   A mise config must ask for versions a reviewer can read there. With
#   `latest` the lockfile still pins one, but `mise upgrade` moves it with no
#   change in the config. A version that can't be read without running mise is
#   reported too, since it can't be compared with the patterns.
package mise.mise.versions

import data.mise.mise.exempt
import data.mise.mise.request

# METADATA
# title: Forbidden version
# entrypoint: true
# description: A tool asks for a version that a forbidden pattern matches (ISSUE-1011).
deny contains {
	"code": "ISSUE-1011",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` asks for the forbidden version `{tool.request}`.",
} if {
	some [config, tool] in _requests
	not request.unreadable(tool)
	some pattern in input.config.forbidden_versions
	glob.match(pattern, null, tool.request)
}

# METADATA
# title: Version that can't be read
# description: A tool's version is a template, is missing or isn't a string (ISSUE-1012).
deny contains {
	"code": "ISSUE-1012",
	"file": config.path,
	"line": tool.line,
	"message": $"The version of tool `{tool.name}` can't be read: {reason}.",
} if {
	some [config, tool] in _requests
	reason := request.unreadable(tool)
}

_requests contains [config, tool] if {
	some config in input.configs
	not exempt.path(input.config.exempt_paths, config.path)
	some tool in config.tools
	not exempt.tool(input.config.exempt_packages, tool.name)
}
