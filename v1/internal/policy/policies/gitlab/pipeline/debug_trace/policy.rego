# METADATA
# title: The pipeline must not turn on CI debug trace
# description: |
#   A job, or the root `variables:` keyword, must not set a forbidden debug
#   variable, such as CI_DEBUG_TRACE, to true, 1 or yes. Go gives each
#   variable's name in upper case as its key, and the forbidden names in upper
#   case. With debug trace on, the job log shows every variable, masked secrets
#   included.
package gitlab.pipeline.debug_trace

# METADATA
# title: Debug trace on
# entrypoint: true
# description: A job or the root `variables:` keyword turns on a forbidden debug variable (ISSUE-203).
deny contains {
	"code": "ISSUE-203",
	"file": v.file,
	"line": v.line,
	"job": v.job,
	"message": sprintf("Job `%s` sets the debug variable `%s` to %q.", [v.job, v.name, v.value]),
} if {
	some v in input.variables
	v.job != ""
	_on(v)
}

deny contains {
	"code": "ISSUE-203",
	"file": v.file,
	"line": v.line,
	"message": sprintf("%s sets the debug variable `%s` to %q.", [_root, v.name, v.value]),
} if {
	some v in input.variables
	v.job == ""
	_on(v)
}

_root := "The root `variables:` keyword of the CI configuration"

_on(v) if {
	v.key in input.config.forbidden_variables
	lower(trim_space(v.value)) in {"true", "1", "yes"}
}
