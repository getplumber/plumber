package github.workflow.triggers.dangerous_triggers_test

import data.github.workflow.triggers.dangerous_triggers as policy

base := {
	"ref": "github.event.workflow_run.head_sha",
	"excludes": [],
	"events": ["issue_comment"],
	"upstreams": [],
	"want": {"issue_comment"},
}

cases := {
	"an outsider's event": {},
	"the head's branch": {"ref": "github.event.workflow_run.head_branch"},
	"the pull request's head": {"ref": "github.event.pull_request.head.ref"},
	"the head_ref context, in another case": {"ref": "github.Head_ref"},
	"the pull request of a comment": {"ref": "refs/pull/${{ github.event.issue.number }}/head"},
	"the pull request of a review": {"ref": "github.event.pull_request.number"},
	"the head's commit, by its id": {"ref": "github.event.workflow_run.head_commit.id"},
	"the base": {"ref": "github.sha", "want": set()},
	"every event, once in one finding": {
		"events": ["fork", "push", "gollum", "pull_request_target"],
		"want": {"fork", "gollum"},
	},
	"a safe event": {"events": ["push", "pull_request"], "want": set()},
	"no event": {"events": [], "want": set()},
	"a value that no stranger can set": {"excludes": ["issue_comment"], "want": set()},
	"a value that some strangers can set": {
		"events": ["fork", "issue_comment"],
		"excludes": ["issue_comment"],
		"want": {"fork"},
	},
	"a review, with no secret for a fork": {
		"events": ["pull_request_review", "pull_request_review_comment"],
		"want": set(),
	},
	"after a push": {"events": [], "upstreams": ["push"], "want": set()},
	"after a pull request": {"events": [], "upstreams": ["push", "pull_request"], "want": {"workflow_run"}},
	"after a review": {"events": [], "upstreams": ["pull_request_review"], "want": {"workflow_run"}},
	"after another workflow_run": {"events": [], "upstreams": ["workflow_run"], "want": {"workflow_run"}},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as document(object.union(base, tc))
	{event | some f in found; some event in _events(f.message)} == object.union(base, tc).want
	count(found) <= 1
}

_events(message) := {event |
	some i, event in split(split(message, "in a run that")[1], "`")
	i % 2 == 1
}

test_finding if {
	found := policy.deny with input as document(object.union(base, {"events": ["fork", "gollum"]}))
	found == {{
		"code": "GH-WORKFLOW-TRIGGERS-2",
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"texts": {{"ref": "github.event.workflow_run.head_sha", "via": [], "conditions": []}},
		"message": concat("", [
			"`actions/checkout` fetches `github.event.workflow_run.head_sha` in a run that `fork` or `gollum` starts, ",
			"so a step that runs it runs a fork's code, in a run that can read the repository's secrets.",
		]),
	}}
}

document(tc) := {"checkouts": [{
	"file": "ci.yml",
	"line": 7,
	"job": "build",
	"refs": [{"ref": "env.REF", "excludes": []}, {"ref": tc.ref, "excludes": tc.excludes}],
	"events": array.concat(
		[{"key": name, "name": name, "upstream": {"event": ""}} | some name in tc.events],
		[{"key": $"workflow_run after {name}", "name": "workflow_run", "upstream": {"event": name}} |
			some name in tc.upstreams
		],
	),
}]}
