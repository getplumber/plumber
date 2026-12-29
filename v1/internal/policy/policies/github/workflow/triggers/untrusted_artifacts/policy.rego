# METADATA
# title: The files of a fork's run must not be executed
# description: |
#   A workflow_run job holds the repository's secrets, and the files that it
#   downloads from a pull request's run can come from a fork. The input gives
#   each step that may download files, once for each job that runs it, with
#   the steps that come after it. Only a step that surely runs the files is
#   reported: a job that reads or publishes them is fine.
package github.workflow.triggers.untrusted_artifacts

import data.lib.attack.github

# METADATA
# title: Files of a fork's run executed
# entrypoint: true
# description: A later step runs the files that a pull request's run uploaded (GH-WORKFLOW-TRIGGERS-4).
deny contains {
	"code": "GH-WORKFLOW-TRIGGERS-4",
	"file": download.step.file,
	"line": download.step.line,
	"job": download.job,
	"refs": {event | some [event, _] in runs},
	"message": concat("", [
		"This step downloads the files of a run that a fork's pull request can start, ",
		$"and {_where(elsewhere, line)} runs them, so code from a fork runs with the repository's rights.",
	]),
} if {
	some download in input.downloads
	places := github.artifact_places(download.step, download.next)
	runs := {[event.key, [step.file != download.step.file, step.line]] |
		some event in download.events
		event.upstream.event == "pull_request"
		github.passes(event.key, download.conditions)
		some [place, steps] in places
		some step in steps
		github.passes(event.key, step.conditions)
		github.runs_from(step, place)
	}
	runs != set()
	[elsewhere, line] := min({at | some [_, at] in runs})
}

_where(false, line) := $"line {line}"

_where(true, _) := "the job that calls it"
