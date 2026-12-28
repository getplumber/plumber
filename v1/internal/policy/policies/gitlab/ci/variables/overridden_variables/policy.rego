# METADATA
# title: The project's CI files must not set a controlled variable
# description: |
#   A controlled variable, such as SAST_DISABLED, belongs in the CI/CD settings.
#   A job or the root `variables:` keyword must not set it in one of the
#   project's own CI files, which Go marks as own. A value that an included
#   template or component ships is left out.
package gitlab.ci.variables.overridden_variables

# METADATA
# title: Controlled variable overridden
# entrypoint: true
# description: The project's CI files set a variable the configuration controls (GL-CI-VARIABLES-2).
deny contains object.union(
	{
		"code": "GL-CI-VARIABLES-2",
		"file": v.file,
		"line": v.line,
		"message": sprintf("%s overrides the controlled variable `%s` with %q.", [_subject(v.job), v.name, v.value]),
	},
	_job(v.job),
) if {
	some v in input.variables
	_controlled(v)
}

_subject(job) := $"Job `{job}`" if job != ""

else := "The root `variables:` keyword of the CI configuration"

_job(job) := {"job": job} if job != ""

else := {}

_controlled(v) if {
	v.own
	v.name in input.config.variables
}
