# METADATA
# title: A run that outsiders can start must not check out their code
# description: |
#   actions/checkout must not fetch code from a fork in a run that holds the
#   repository's secrets and that an outsider can start. GH-WORKFLOW-TRIGGERS-3
#   covers pull_request_target. A review of a fork's pull request starts a run
#   with no secret and a read-only token, like pull_request. A workflow_run is
#   safe when every workflow it follows is in the repository and none of them
#   runs on a pull request. The input gives each checkout that sets a ref, the
#   values the ref can hold, and the events that reach it. An event that a
#   condition of the job, or of a job it waits for, closes to every stranger
#   isn't there, and a value lists the events its own conditions close.
package github.workflow.triggers.dangerous_triggers

import data.lib.github

_dangerous := {
	"discussion",
	"discussion_comment",
	"fork",
	"gollum",
	"issue_comment",
	"workflow_run",
}

_from_pull_request := {
	"pull_request",
	"pull_request_review",
	"pull_request_review_comment",
	"pull_request_target",
	"workflow_run",
}

_untrusted := {
	`(?i)github\.head_ref`,
	`(?i)github\.event\.pull_request\.(head\.(sha|ref)|number|merge_commit_sha)`,
	`(?i)github\.event\.workflow_run\.(head_(sha|branch)|head_commit\.id)`,
	`(?i)github\.event\.issue\.number`,
}

# METADATA
# title: Outside code checked out with secrets
# entrypoint: true
# description: A run that an outsider can start checks out code from a fork (GH-WORKFLOW-TRIGGERS-2).
deny contains {
	"code": "GH-WORKFLOW-TRIGGERS-2",
	"file": checkout.file,
	"line": checkout.line,
	"job": checkout.job,
	"texts": fetched,
	"message": concat("", [
		$"`actions/checkout` fetches `{first.ref}`{github.sent_from(first.via)} in a run that {listed} starts, ",
		"so a step that runs it runs a fork's code, in a run that can read the repository's secrets.",
	]),
} if {
	some checkout in input.checkouts
	found := {[github.text(source), event.name] |
		some event in checkout.events
		event.name in _dangerous
		_open(event)
		some source in checkout.refs
		not event.key in source.excludes
		some pattern in _untrusted
		regex.match(pattern, source.ref)
	}
	fetched := {text | some [text, _] in found}
	first := min(fetched)
	events := {event | some [_, event] in found}
	listed := concat(" or ", [$"`{event}`" | some event in events])
}

_open(event) if event.name != "workflow_run"

_open(event) if event.upstream.event in _from_pull_request
