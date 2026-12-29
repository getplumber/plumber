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
# description: The first job that runs a merge request's code next to a secret.
paths contains {
	"grade": attack.grade([gitlab.barrier]),
	"title": $"Anyone who opens a merge request can use {attack.listed(secrets)}",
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
	[_, _, job, starts, script, doubts, secrets] := min({[count(stops), i, found, at, line, stops, held] |
		some i, found in input.jobs
		held := sort({v.name |
			some v in input.variables
			v.name in input.unprotected
			gitlab.reachable(v, found.environment)
		})
		held != []
		at := gitlab.starts(found, input.workflow)
		[_, _, line, stops] := min({[count(doubt), n, script, doubt] |
			some n, script in found.scripts
			doubt := _doubts(script)
		})
	})
}

_doubts(script) := [] if {
	attack.runs_code(script.commands)
} else := [{
	"kind": "barrier",
	"file": script.file,
	"line": script.line,
	"text": "nothing proves that this line runs their code",
}] if {
	not _harmless(script)
}

_harmless(script) if {
	script.parsed
	attack.harmless(script.commands)
}

_link(names) := {
	"kind": "link",
	"code": input.code,
	"text": $"every merge request pipeline gets {attack.listed(names)}, which isn't protected",
}
