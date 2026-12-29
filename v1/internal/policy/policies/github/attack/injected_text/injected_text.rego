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
# description: For each job, the path with the fewest barriers.
paths contains {
	"grade": attack.grade(barriers),
	"title": github.title(event, goals),
	"steps": array.flatten([
		github.entry(event),
		attack.link(job.link, "their text runs as code"),
		barriers,
		[goal.step | some goal in goals],
	]),
} if {
	some job in input.jobs
	goals := github.goals(job)
	goals != []
	[_, event, barriers] := min({[count(stops), started, stops] |
		some started in job.events
		github.starts(job, started)
		_carries(started, job.link.refs)
		stops := github.barriers(job, started)
	})
}

_carries(event, refs) if {
	_whole_run(event)
	some ref in refs
	regex.match(_texts[event.name], ref)
}

_carries(event, refs) if {
	event.name == "workflow_run"
	some ref in refs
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
