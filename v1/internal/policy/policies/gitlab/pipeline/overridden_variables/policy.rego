# METADATA
# title: The project's CI files must not set a controlled variable
# description: |
#   A controlled variable, such as SAST_DISABLED, belongs in the CI/CD settings.
#   A job or the root `variables:` keyword must not set it in one of the
#   project's own CI files, which Go marks as own. A value that an included
#   template or component ships is left out.
package gitlab.pipeline.overridden_variables

# METADATA
# title: Controlled variable overridden
# entrypoint: true
# description: The project's CI files set a variable the configuration controls (ISSUE-205).
deny contains {
	"code": "ISSUE-205",
	"file": v.file,
	"line": v.line,
	"job": v.job,
	"message": sprintf("Job `%s` overrides the controlled variable `%s` with %q.", [v.job, v.name, v.value]),
} if {
	some v in input.variables
	v.job != ""
	_controlled(v)
}

deny contains {
	"code": "ISSUE-205",
	"file": v.file,
	"line": v.line,
	"message": sprintf("%s overrides the controlled variable `%s` with %q.", [_root, v.name, v.value]),
} if {
	some v in input.variables
	v.job == ""
	_controlled(v)
}

_root := "The root `variables:` keyword of the CI configuration"

_controlled(v) if {
	v.own
	v.name in input.config.variables
}
