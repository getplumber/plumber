package github.workflow.triggers.dangerous_triggers_test

import data.github.workflow.triggers.dangerous_triggers as policy

base := {
	"ref": "github.event.workflow_run.head_sha",
	"source": [],
	"checkout": [],
	"run": [],
	"events": ["issue_comment"],
	"upstreams": [],
	"want": {"issue_comment"},
}

push_only := "github.event.workflow_run.event == 'push'"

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
	"a condition on the checkout": {"checkout": [push_only], "want": set()},
	"a condition on what sets the ref": {"source": ["always()", push_only], "want": set()},
	"a condition on the job that calls": {"run": [push_only], "want": set()},
	"a condition that lets outsiders in": {"checkout": ["github.event.comment.author_association != 'OWNER'"]},
	"a workflow_run that names no workflow": {"events": ["workflow_run"], "want": {"workflow_run"}},
	"after a push": {"events": ["workflow_run"], "upstreams": ["Release"], "want": set()},
	"after a pull request": {"events": ["workflow_run"], "upstreams": ["Release", "CI"], "want": {"workflow_run"}},
	"after a workflow named by its path": {
		"events": ["workflow_run"],
		"upstreams": [".github/workflows/nightly.yml", "nightly.yml"],
		"want": set(),
	},
	"after a workflow named by the end of its file": {
		"events": ["workflow_run"],
		"upstreams": ["ly.yml"],
		"want": {"workflow_run"},
	},
	"after a workflow that isn't there": {"events": ["workflow_run"], "upstreams": ["Gone"], "want": {"workflow_run"}},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as document(object.union(base, tc))
	{event | some f in found; some event in f.triggers} == object.union(base, tc).want
	count(found) <= 1
}

guard_cases := {
	"github.event.pull_request.head.repo.full_name == github.repository",
	"github.repository == github.event.pull_request.head.repo.full_name",
	"github.event.pull_request.head.repo.fork == false",
	"github.event.pull_request.head.repo.fork != true",
	"!github.event.pull_request.head.repo.fork",
	"github.event.comment.author_association == 'MEMBER'",
	`contains(fromJSON('["OWNER"]'), github.event.comment.author_association)`,
}

test_guard[condition] if {
	some condition in guard_cases
	found := policy.deny with input as document(object.union(base, {"checkout": [condition]}))
	found == set()
}

test_finding if {
	found := policy.deny with input as document(object.union(base, {"events": ["fork", "gollum"]}))
	found == {{
		"code": "GH-WORKFLOW-TRIGGERS-2",
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"ref": "github.event.workflow_run.head_sha",
		"refs": {"github.event.workflow_run.head_sha"},
		"triggers": {"fork", "gollum"},
		"message": concat("", [
			"`actions/checkout` fetches `github.event.workflow_run.head_sha` in a run that `fork` or `gollum` starts, ",
			"so code from a fork runs with the repository's secrets.",
		]),
	}}
}

document(tc) := {
	"checkouts": [{
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"refs": [{"ref": "env.REF", "conditions": []}, {"ref": tc.ref, "conditions": tc.source}],
		"conditions": tc.checkout,
		"runs": [{"events": tc.events, "workflows": tc.upstreams, "conditions": tc.run}],
	}],
	"workflows": [
		{"name": "CI", "path": ".github/workflows/ci.yml", "events": ["pull_request", "push"]},
		{"name": "Release", "path": ".github/workflows/release.yml", "events": ["push"]},
		{"name": "", "path": ".github/workflows/nightly.yml", "events": ["schedule"]},
	],
}
