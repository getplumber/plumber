# METADATA
# title: The repository must have a mise config
# description: |
#   With mise.config.required on, the repository must commit at least one mise config
#   outside exempt_paths. A .tool-versions file alone doesn't count: it is
#   asdf's file. The input gives the path of every mise config, and of every
#   mise folder the run couldn't read.
package mise.config.required

import data.mise.exempt

# METADATA
# title: Mise config missing
# entrypoint: true
# description: No mise config outside the exempted paths (ISSUE-1010).
deny contains {
	"code": "ISSUE-1010",
	"file": "",
	"line": 0,
	"message": concat("", [
		"The repository has no mise config (`mise.toml`), ",
		"so the tools CI uses aren't declared or locked with mise.",
	]),
} if {
	every path in input.configs {
		exempt.path(input.config.exempt_paths, path)
	}
}
