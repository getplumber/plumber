# METADATA
# title: CI/CD settings variables must be masked
# description: |
#   Each variable set in the project's CI/CD settings must be masked, so
#   that its value doesn't print in job logs. File variables are left out.
package gitlab.project.variables.masked

# METADATA
# title: Unmasked variable
# entrypoint: true
# description: A CI/CD settings variable isn't masked (ISSUE-202).
deny contains {
	"code": "ISSUE-202",
	"file": "",
	"line": 0,
	"message": $"The CI/CD settings variable {_variable(v)} is not masked and its value prints in job logs.",
} if {
	some v in input.variables
	lower(v.type) != "file"
	not v.masked
}

_variable(v) := $"`{v.name}`" if v.environment == "*"

_variable(v) := $"`{v.name}` (environment `{v.environment}`)" if v.environment != "*"
