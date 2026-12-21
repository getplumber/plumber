# METADATA
# title: Jobs run on authorized runners
# description: |
#   A job in scope, by default one that reads secrets, must ask for an
#   authorized runner: its tags satisfy an entry of authorized_runners, none
#   is a forbidden label, and no GitLab.com hosted runner can pick it up when
#   those are forbidden. A trigger job runs on no runner, and a job whose tags
#   can't be read in full is left out. Each combination of
#   a parallel:matrix that sets the tags is judged on its own.
package gitlab.pipeline.authorized_runners

# METADATA
# title: Unauthorized runner
# entrypoint: true
# description: |
#   A job asks for a runner no authorized entry covers, a forbidden label or
#   a GitLab.com hosted runner (ISSUE-511), or only the variables in its tags
#   decide (ISSUE-512).
deny contains _finding("ISSUE-511", job, request, reason) if {
	some job in input.jobs
	_in_scope(job)
	some request in job.requests
	reason := _unauthorized(request.tags)
}

# METADATA
# title: Unknowable runner
deny contains _finding("ISSUE-512", job, request, reason) if {
	some job in input.jobs
	_in_scope(job)
	some request in job.requests
	not _unauthorized(request.tags)
	reason := _unknowable(request.tags)
}

_in_scope(job) if {
	not job.trigger
	job.tags_resolved
	input.config.applies_to.all_jobs
}

_in_scope(job) if {
	not job.trigger
	job.tags_resolved
	_capabilities[job.name]
}

_finding(code, job, request, reason) := {
	"code": code,
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": sprintf("Job %#q%s%s asks for %s %s.", [
		job.name,
		_has_capability(job.name),
		_in_combination(request.matrix),
		_labels(request.tags),
		reason,
	]),
}

_has_capability(name) := "" if {
	input.config.applies_to.all_jobs
} else := sprintf(" has the capability %#q (%#q) and", [found.name, found.tool]) if {
	found := _capabilities[name]
}

_in_combination(matrix) := "" if {
	matrix == {}
} else := sprintf(" in the matrix combination %s", [concat(", ", pairs)]) if {
	pairs := [sprintf("`%s=%s`", [name, matrix[name]]) | some name in sort(object.keys(matrix))]
}

_labels(tags) := "no runner tag," if {
	tags == []
} else := sprintf("the runner label `%s`,", [tags[0].text]) if {
	count(tags) == 1
} else := sprintf("the runner labels %s,", [concat(", ", [sprintf("`%s`", [tag.text]) | some tag in tags])])
