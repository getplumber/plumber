# METADATA
# title: CI/CD settings variables must be protected
# description: |
#   Each variable set in the project's CI/CD settings must be protected, so
#   that only pipelines on protected branches and tags get it.
package gitlab.project.variables.protected

# METADATA
# title: Unprotected variable
# entrypoint: true
# description: A CI/CD settings variable isn't protected (ISSUE-201).
deny contains {
	"code": "ISSUE-201",
	"file": "",
	"line": 0,
	"message": concat(" ", [
		$"The CI/CD settings variable {_variable(v)} is not protected",
		"and reaches pipelines on unprotected branches.",
	]),
} if {
	some v in input.variables
	not v.protected
}

_variable(v) := $"`{v.name}`" if v.environment == "*"

_variable(v) := $"`{v.name}` (environment `{v.environment}`)" if v.environment != "*"
