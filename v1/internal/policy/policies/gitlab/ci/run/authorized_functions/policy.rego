# METADATA
# title: CI/CD functions must come from authorized sources
# description: |
#   The function of each `run:` step must match one of
#   config.trusted_functions, or live under the project's top-level group
#   on one of its hosts when config.trust_same_group_functions is on. A
#   reference with a variable, with a `.` or `..` segment, or that Plumber
#   can't resolve, is never trusted. Go leaves local and builtin functions
#   out.
package gitlab.ci.run.authorized_functions

# METADATA
# title: Untrusted function source
# entrypoint: true
# description: A `run:` step calls a function from a source the configuration doesn't trust (GL-CI-RUN-1).
deny contains {
	"code": "GL-CI-RUN-1",
	"file": fn.file,
	"line": fn.line,
	"job": fn.job,
	"message": _message(fn),
} if {
	some fn in input.functions
	not _trusted(fn)
}

_message(fn) := sprintf("Job `%s` uses the function `%s` from an untrusted source.", [fn.job, fn.ref]) if {
	fn.resolved
} else := sprintf(
	"Job `%s` runs a function `%s` that can't be resolved, so its source can't be checked.",
	[fn.job, fn.ref],
)

_trusted(fn) if {
	fn.resolved
	not fn.variable
	not fn.dot_segment
	_authorized(fn.canonical)
}

_authorized(ref) if {
	some pattern in input.config.trusted_functions
	glob.match(pattern, null, ref)
}

_authorized(ref) if {
	input.config.trust_same_group_functions
	input.project.group != ""
	some host in input.project.hosts
	startswith(ref, $"{host}/{input.project.group}/")
}
