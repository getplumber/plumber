# METADATA
# title: CI/CD functions must come from authorized sources
# description: |
#   The function of each `run:` step must match a trusted_functions pattern, or
#   live on the project's GitLab, under its top-level group, when
#   trust_same_group_functions is on. Local and builtin functions are out of
#   scope. A reference with a variable, or with a `.` or `..` segment, is
#   never trusted.
package gitlab.functions.authorized_sources

# METADATA
# title: Untrusted function source
# entrypoint: true
# description: A `run:` step calls a function from a source the configuration doesn't trust (ISSUE-415).
deny contains {
	"code": "ISSUE-415",
	"file": fn.file,
	"line": fn.line,
	"job": job.name,
	"message": sprintf("Job `%s` uses the function `%s` from an untrusted source.", [job.name, fn.ref]),
} if {
	some job in input.ci.jobs
	some fn in object.get(job, "functions", [])
	not fn.kind in {"local", "builtin"}
	not _trusted(lower(fn.ref), input.config, object.get(input, "project", {}))
}

_trusted(ref, config, project) if {
	not contains(ref, "$")
	not _dot_segment(ref)
	_authorized(ref, config, project)
}

_authorized(ref, config, _) if {
	some pattern in object.get(config, "trusted_functions", [])
	glob.match(lower(pattern), null, ref)
}

_authorized(ref, config, project) if {
	config.trust_same_group_functions
	group := lower(split(object.get(project, "path", ""), "/")[0])
	group != ""
	some host in {object.get(project, "host", ""), object.get(project, "registry_host", "")}
	host != ""
	startswith(ref, $"{host}/{group}/")
}

_dot_segment(ref) if {
	some segment in split(ref, "/")
	segment in {".", ".."}
}

_dot_segment(ref) if contains(ref, "%2e")
