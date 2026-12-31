# METADATA
# title: A pull_request_target run must not check out the pull request
# description: |
#   actions/checkout must not fetch the head of the pull request in a run
#   that pull_request_target starts, since the run holds the repository's
#   secrets. The input gives each checkout that sets a ref, the values the
#   ref can hold, followed through step outputs, job outputs and env, and
#   the events that reach it from the repository's own workflows. An event
#   that a condition closes to every stranger isn't there.
package github.workflow.triggers.untrusted_checkout

import data.lib.github

_untrusted := `(?i)github\.(head_ref|event\.(number|pull_request\.(head\.(sha|ref)|number|merge_commit_sha)))`

# METADATA
# title: Pull request checked out with secrets
# entrypoint: true
# description: A pull_request_target run checks out the head of the pull request (GH-WORKFLOW-TRIGGERS-3).
deny contains {
	"code": "GH-WORKFLOW-TRIGGERS-3",
	"file": checkout.file,
	"line": checkout.line,
	"job": checkout.job,
	"texts": found,
	"message": concat("", [
		$"`actions/checkout` fetches `{first.ref}`{github.sent_from(first.via)} in a run that `pull_request_target` starts, ",
		"so a step that runs it runs a fork's code, in a run that can read the repository's secrets.",
	]),
} if {
	some checkout in input.checkouts
	some event in checkout.events
	event.name == "pull_request_target"
	found := {github.text(source) |
		some source in checkout.refs
		not event.key in source.excludes
		regex.match(_untrusted, source.ref)
	}
	first := min(found)
}
