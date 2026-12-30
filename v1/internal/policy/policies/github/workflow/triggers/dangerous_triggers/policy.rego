# METADATA
# title: A run that outsiders can start must not check out their code
# description: |
#   actions/checkout must not fetch code from a fork in a run that holds the
#   repository's secrets and that an outsider can start. GH-WORKFLOW-TRIGGERS-3 covers
#   pull_request_target. A workflow_run is safe when every workflow it follows
#   is in the repository and none of them runs on a pull request. A condition
#   on the job, on the step, or on what sets the ref clears the finding when it
#   keeps outsiders out. The input gives each checkout that sets a ref, the
#   values the ref can hold, and the runs that reach it.
package github.workflow.triggers.dangerous_triggers

_dangerous := {
	"discussion",
	"discussion_comment",
	"fork",
	"gollum",
	"issue_comment",
	"pull_request_review",
	"pull_request_review_comment",
	"workflow_run",
}

_from_pull_request := {"pull_request", "pull_request_target", "workflow_run"}

_untrusted := {
	`(?i)github\.head_ref`,
	`(?i)github\.event\.pull_request\.(head\.(sha|ref)|number|merge_commit_sha)`,
	`(?i)github\.event\.workflow_run\.(head_(sha|branch)|head_commit\.id)`,
	`(?i)github\.event\.issue\.number`,
}

_guards := {
	`head\.repo\.full_name\s*==\s*github\.repository`,
	`github\.repository\s*==\s*[^=]*head\.repo\.full_name`,
	`head\.repo\.fork\s*==\s*false`,
	`head\.repo\.fork\s*!=\s*true`,
	`!\s*github\.event\.pull_request\.head\.repo\.fork`,
	`github\.event\.workflow_run\.event\s*==\s*['"]push['"]`,
	`author_association\s*==\s*['"](OWNER|MEMBER|COLLABORATOR)['"]`,
	`contains\(.*(OWNER|MEMBER|COLLABORATOR).*author_association`,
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
	"ref": ref,
	"refs": refs,
	"triggers": events,
	"message": concat("", [
		$"`actions/checkout` fetches `{ref}` in a run that {listed} starts, ",
		"so code from a fork runs with the repository's secrets.",
	]),
} if {
	some checkout in input.checkouts
	not _guarded(checkout.conditions)
	refs := _refs(checkout.refs)
	ref := min(refs)
	events := {event |
		some run in checkout.runs
		not _guarded(run.conditions)
		some event in run.events
		event in _dangerous
		not _trusted(event, run.workflows)
	}
	events != set()
	listed := concat(" or ", [$"`{event}`" | some event in events])
}

_refs(sources) := {source.ref |
	some source in sources
	some pattern in _untrusted
	regex.match(pattern, source.ref)
	not _guarded(source.conditions)
}

_guarded(conditions) if {
	some condition in conditions
	some guard in _guards
	regex.match(guard, condition)
}

_trusted("workflow_run", names) if {
	names != []
	every name in names {
		_known(name)
		not _open(name)
	}
}

_known(name) if {
	some workflow in input.workflows
	_named(workflow, name)
}

_open(name) if {
	some workflow in input.workflows
	_named(workflow, name)
	some event in workflow.events
	event in _from_pull_request
}

_named(workflow, name) if workflow.name == name

_named(workflow, name) if {
	workflow.name == ""
	endswith($"/{workflow.path}", $"/{name}")
}
