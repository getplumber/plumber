# METADATA
# title: A pull_request_target run must not check out the pull request
# description: |
#   actions/checkout must not fetch the head of the pull request in a run
#   that pull_request_target starts, since the run holds the repository's
#   secrets. The input gives each checkout that sets a ref, the values the
#   ref can hold, followed through step outputs, job outputs and env, and
#   the runs that reach it from the repository's own workflows. A condition
#   that keeps forks out doesn't clear the finding.
package github.workflow.triggers.untrusted_checkout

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
	"ref": ref,
	"refs": refs,
	"message": concat("", [
		$"`actions/checkout` fetches `{ref}` in a run that `pull_request_target` starts, ",
		"so code from a fork runs with the repository's secrets.",
	]),
} if {
	some checkout in input.checkouts
	some run in checkout.runs
	"pull_request_target" in run.events
	refs := {source.ref | some source in checkout.refs; regex.match(_untrusted, source.ref)}
	ref := min(refs)
}
