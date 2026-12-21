# METADATA
# title: CI/CD functions must come from authorized sources
# description: |
#   The function of each `run:` step must match one of
#   config.trusted_functions, or live under the project's top-level group
#   on one of its hosts when config.trust_same_group_functions is on. A
#   reference with a variable, or with a `.` or `..` segment, is never
#   trusted. Go leaves local and builtin functions out.
package gitlab.functions.authorized_sources

# METADATA
# title: Untrusted function source
# entrypoint: true
# description: A `run:` step calls a function from a source the configuration doesn't trust (ISSUE-415).
deny contains {
	"code": "ISSUE-415",
	"file": fn.file,
	"line": fn.line,
	"job": fn.job,
	"message": sprintf("Job `%s` uses the function `%s` from an untrusted source.", [fn.job, fn.ref]),
} if {
	some fn in input.functions
	not _trusted(fn)
}

_trusted(fn) if {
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
