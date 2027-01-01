# METADATA
# title: A stranger's code runs in a job
# description: |
#   The input gives each checkout that a finding says fetches a fork's code,
#   once for each job that runs it, with the steps that come after it. A step
#   that downloads the files of a fork's run counts as a checkout too. A path
#   needs an event that a stranger starts, a checkout that really fetches
#   their code, a later step that runs it, and something worth reaching.
#   actions/checkout refuses a fork's code in a pull_request_target or
#   workflow_run run when its version has the input allow-unsafe-pr-checkout
#   and the step doesn't set it, so there is no path. A version that wasn't
#   read, or a step that may not run the code, is a doubt.
package github.attack.untrusted_code

import data.lib.attack
import data.lib.attack.github

# METADATA
# title: Paths of a stranger's code
# entrypoint: true
# description: For each job and what it leads to, the path with the fewest barriers.
paths contains {
	"grade": attack.grade(stops),
	"title": github.title(event, ending.goals),
	"whole": github.whole(ending.goals),
	"steps": array.flatten([
		github.arrives(event, job.texts, job.link.refs),
		attack.link(job.link, _brings(job.step.uses)),
		attack.runs(step),
		stops,
		ending.steps,
	]),
} if {
	some job in input.jobs
	endings := github.endings(job, input.restorers)
	endings != set()
	[_, event, step, barriers] := min({[count(found), started, ran, found] |
		some started in job.events
		github.starts(job, started)
		_fetches(started, job)
		not _refused(started.name, job.checkout)
		some [doubts, ran] in _running(job, started.key)
		found := array.flatten([
			github.barriers(job, started),
			_version(started.name, job), _repository(job),
			doubts,
		])
	})
	some ending in endings
	stops := array.concat(barriers, ending.barriers)
}

_fetches(event, job) if {
	_commit(event, job.link.refs)
	_same_network(job.checkout.repository)
}

_fetches(event, job) if {
	_commit(event, job.link.refs)
	_unclear(job.checkout.repository)
}

_fetches(event, job) if _fork_branch(event, job)

_fetches(event, job) if {
	_artifact(job.step.uses)
	event.upstream.event == "pull_request"
}

_commit(event, refs) if {
	some ref in refs
	regex.match(_commits[event.name], ref)
}

_commit(event, refs) if {
	event.upstream.event == "pull_request"
	some ref in refs
	regex.match(`(?i)github\.event\.workflow_run\.(head_sha|head_commit\.id)`, ref)
}

_fork_branch(event, job) if {
	_fork(job.checkout.repository)
	_of_pull_request(event)
	some ref in job.link.refs
	regex.match(_branches[event.name], ref)
}

_of_pull_request(event) if event.name == "pull_request_target"

_of_pull_request(event) if github.after_pull_request(event.upstream.event)

_commits := {
	"pull_request_target": `(?i)github\.event\.(number|pull_request\.(head\.sha|number|merge_commit_sha))`,
	"issue_comment": `(?i)github\.event\.issue\.number`,
}

_branches := {
	"pull_request_target": `(?i)github\.(head_ref|event\.pull_request\.head\.ref)`,
	"workflow_run": `(?i)github\.event\.workflow_run\.head_branch`,
}

_artifact(uses) if data.lib.github.action(uses) != "actions/checkout"

_running(job, key) := {found |
	some [place, steps] in _places(job)
	found := github.running_step(job.step.index, steps, place, key)
}

_places(job) := data.lib.github.artifact_places(job.step, job.next) if {
	_artifact(job.step.uses)
} else := {data.lib.github.checkout_place(job.step, job.next)}

_brings(uses) := "the job downloads files of their run" if {
	_artifact(uses)
} else := "the job downloads their code"

_same_network("")

_same_network(repository) if regex.match(_this_repository, repository)

_same_network(repository) if lower(repository) == lower(input.repository)

_same_network(repository) if _fork(repository)

_this_repository := `(?i)\bgithub\.(repository|event\.(repository|pull_request\.base\.repo)\.full_name)\b`

_fork(repository) if regex.match(`(?i)head\.repo\.|head_repository\.`, repository)

_unclear(repository) if {
	contains(repository, "${{")
	not _same_network(repository)
}

_repository(job) := [github.barrier(job.link.file, job.link.line, text)] if {
	_unclear(job.checkout.repository)
	text := "the checkout may read another repository"
} else := []

_guarded_events := {"pull_request_target", "workflow_run"}

_refused(event, checkout) if {
	event in _guarded_events
	checkout.refuses
	not _allowed(checkout.allows)
}

_allowed(allows) if not lower(allows) in {"", "false"}

_version(event, job) := [github.barrier(job.link.file, job.link.line, text)] if {
	event in _guarded_events
	not _artifact(job.step.uses)
	not job.checkout.read
	not _allowed(job.checkout.allows)
	text := "this version of the checkout may refuse a fork's code"
} else := []
