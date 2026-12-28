# METADATA
# title: No tool may use a forbidden version
# description: |
#   A mise config must ask for versions a reviewer can read there. With
#   `latest` the lockfile still pins one, but `mise upgrade` moves it with no
#   change in the config. A version that can't be read without running mise is
#   reported too, since it can't be compared with the patterns.
package mise.versions.forbidden_versions

import data.mise.request
import data.mise.tools

# METADATA
# title: Forbidden version
# entrypoint: true
# description: A tool asks for a version that a forbidden pattern matches (MISE-VERSIONS-1).
deny contains {
	"code": "MISE-VERSIONS-1",
	"file": config.path,
	"line": tool.line,
	"message": $"Tool `{tool.name}` asks for the forbidden version `{tool.request}`.",
} if {
	some [config, tool] in tools.judged
	not request.unreadable(tool)
	some pattern in input.config.versions
	glob.match(pattern, null, tool.request)
}

# METADATA
# title: Version that can't be read
# description: A tool's version is a template, is missing or isn't a string (MISE-VERSIONS-2).
deny contains {
	"code": "MISE-VERSIONS-2",
	"file": config.path,
	"line": tool.line,
	"message": $"The version of tool `{tool.name}` can't be read: {reason}.",
} if {
	some [config, tool] in tools.judged
	reason := request.unreadable(tool)
}
