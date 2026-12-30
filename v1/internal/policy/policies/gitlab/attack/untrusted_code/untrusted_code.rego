# METADATA
# title: A stranger's code runs in a job
# description: |
#   A merge request pipeline runs the code of the merge request. The input
#   gives the variables that a finding says aren't protected, every job with
#   its script and its rules, and the CI/CD variables of the settings. A path
#   needs a job that a merge request starts, whose script runs the
#   repository's files, and an unprotected secret. A member always has to
#   start the pipeline of a fork in the parent project, so it is never worse
#   than a D.
package gitlab.attack.untrusted_code

import data.lib.attack
import data.lib.attack.gitlab

# METADATA
# title: Path of a stranger's code
# entrypoint: true
# description: |
#   The job that runs a merge request's code next to the most secrets, among
#   those with the fewest doubts.
paths contains {
	"grade": attack.grade([gitlab.barrier]),
	"title": $"Anyone who opens a merge request can use {attack.listed(secrets)}",
	"also": _findings,
	"steps": array.flatten([
		gitlab.entry(job.name, starts),
		attack.runs(script),
		_link(secrets),
		gitlab.barrier,
		doubts,
		[gitlab.goal(name) | some name in secrets],
	]),
} if {
	gitlab.pipeline_starts(input.workflow)
	[_, _, _, job, starts, script, doubts, secrets] := min(_found)
}

_findings contains {"code": input.code, "file": "", "line": 0, "refs": [name]} if {
	some [_, _, _, _, _, _, _, held] in _found
	some name in held
}

_found contains [count(stops), 0 - count(held), i, job, at, line, stops, held] if {
	some i, job in input.jobs
	held := sort({v.name |
		some v in input.variables
		v.name in input.unprotected
		gitlab.reachable(v, job.environment)
	})
	held != []
	at := gitlab.starts(job, input.workflow)
	[line, stops] := gitlab.running(job.scripts)
}

_link(names) := {
	"kind": "link",
	"code": input.code,
	"text": $"every merge request pipeline gets {attack.listed(names)}, which isn't protected",
}
