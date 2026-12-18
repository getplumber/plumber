# METADATA
# title: The pipeline must not turn on CI debug trace
# description: |
#   A job, or the root `variables:` keyword, must not set a forbidden debug
#   variable, such as CI_DEBUG_TRACE, to true, 1 or yes. The names compare
#   case-insensitively. With debug trace on, the job log shows every variable,
#   masked secrets included.
package gitlab.pipeline.debug_trace

# METADATA
# title: Debug trace on
# entrypoint: true
# description: A job or the root `variables:` keyword turns on a forbidden debug variable (ISSUE-203).
deny contains {
	"code": "ISSUE-203",
	"file": v.file,
	"line": v.line,
	"job": job.name,
	"message": sprintf("Job `%s` sets the debug variable `%s` to %q.", [job.name, name, v.value]),
} if {
	some job in input.ci.jobs
	some name, v in object.get(job, "variables", {})
	_on(name, v.value)
}

deny contains {
	"code": "ISSUE-203",
	"file": v.file,
	"line": v.line,
	"message": sprintf("%s sets the debug variable `%s` to %q.", [_root, name, v.value]),
} if {
	some name, v in object.get(input.ci, "variables", {})
	_on(name, v.value)
}

_root := "The root `variables:` keyword of the CI configuration"

_on(name, value) if {
	upper(name) in {upper(f) | some f in object.get(input.config, "forbidden_variables", [])}
	lower(trim_space(value)) in {"true", "1", "yes"}
}
