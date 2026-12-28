# METADATA
# title: The pipeline must not turn on CI debug trace
# description: |
#   A job, or the root `variables:` keyword, must not set a forbidden debug
#   variable, such as CI_DEBUG_TRACE, to true, 1 or yes. Go gives each
#   variable's name in upper case as its key, and the forbidden names in upper
#   case. With debug trace on, the job log shows every variable, masked secrets
#   included.
package gitlab.ci.variables.debug_trace

import data.lib.debug_trace

# METADATA
# title: Debug trace on
# entrypoint: true
# description: A job or the root `variables:` keyword turns on a forbidden debug variable (GL-CI-VARIABLES-1).
deny contains object.union(
	{
		"code": "GL-CI-VARIABLES-1",
		"file": v.file,
		"line": v.line,
		"message": sprintf("%s sets the debug variable `%s` to %q.", [_subject(v.job), v.name, v.value]),
	},
	_job(v.job),
) if {
	some v in input.variables
	_on(v)
}

_subject(job) := $"Job `{job}`" if job != ""

else := "The root `variables:` keyword of the CI configuration"

_job(job) := {"job": job} if job != ""

else := {}

_on(v) if {
	v.key in input.config.forbidden_variables
	debug_trace.on(v.value)
}
