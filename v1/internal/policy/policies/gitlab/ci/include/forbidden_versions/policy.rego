# METADATA
# title: Includes must not use a forbidden version
# description: |
#   A component or a project include must not pin a version that
#   forbidden_versions names, such as main or latest, which can change under
#   the pipeline. The patterns are globs. With
#   default_branch_is_forbidden_version, the project's default branch is
#   forbidden too.
package gitlab.ci.include.forbidden_versions

import data.gitlab.ci.include.forbidden

# METADATA
# title: Forbidden include version
# entrypoint: true
# description: An include pins a forbidden version (GL-CI-INCLUDE-3).
deny contains {
	"code": "GL-CI-INCLUDE-3",
	"file": inc.file,
	"line": inc.line,
	"refs": [inc.project],
	"message": $"The include `{inc.source}` uses the forbidden version `{inc.version}`.",
} if {
	some inc in input.includes
	_forbidden(inc.version)
}

_forbidden(version) if forbidden.version(version, input.config.forbidden_versions)

_forbidden(version) if {
	input.config.default_branch_is_forbidden_version
	input.default_branch != ""
	version == input.default_branch
}
