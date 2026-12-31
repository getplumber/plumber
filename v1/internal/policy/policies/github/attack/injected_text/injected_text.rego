# METADATA
# title: A stranger's text runs in a script
# description: |
#   The input gives each script that a finding says runs an outsider's text,
#   once for each job that runs it, with the events that start the job, its
#   conditions, and what the job holds. A path needs an event that a stranger
#   starts and that carries the text, and something worth reaching: a fork's
#   pull_request run has no secret and a read-only token, so it isn't one.
package github.attack.injected_text

import data.lib.attack
import data.lib.attack.github

# METADATA
# title: Paths of a stranger's text
# entrypoint: true
# description: For each job and what it leads to, the path with the fewest barriers.
paths contains {
	"grade": attack.grade(stops),
	"title": github.title(event, ending.goals),
	"whole": github.whole(ending.goals),
	"steps": array.flatten([
		github.arrives(event, job.texts, _carried(event, job.link.refs)),
		attack.injects(job.link),
		stops,
		ending.steps,
	]),
} if {
	some job in input.jobs
	endings := github.endings(job, input.restorers)
	endings != set()
	[_, event, barriers] := min({[count(found), started, found] |
		some started in job.events
		github.starts(job, started)
		_carried(started, job.link.refs) != set()
		found := github.barriers(job, started)
	})
	some ending in endings
	stops := array.concat(barriers, ending.barriers)
}

_carried(event, refs) := {ref | some ref in refs; _carries(event, ref)}

_carries(event, ref) if {
	_whole_run(event)
	regex.match(_texts[event.name], ref)
}

_carries(event, ref) if {
	event.name == "workflow_run"
	regex.match(`(?i)^github\.event\.workflow_run\.display_title$`, ref)
}

_whole_run(event) if event.name != "workflow_run"

_whole_run(event) if github.after_pull_request(event.upstream.event)

_texts := {
	"issues": `(?i)^github\.event\.issue\.`,
	"issue_comment": `(?i)^github\.event\.(issue|comment)\.`,
	"discussion": `(?i)^github\.event\.discussion\.`,
	"discussion_comment": `(?i)^github\.event\.(discussion|comment)\.`,
	"pull_request_target": `(?i)^github\.(head_ref$|event\.pull_request\.)`,
	"workflow_run": `(?i)^github\.event\.workflow_run\.`,
}
