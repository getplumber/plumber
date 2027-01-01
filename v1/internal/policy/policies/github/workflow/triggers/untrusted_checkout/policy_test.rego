package github.workflow.triggers.untrusted_checkout_test

import data.github.workflow.triggers.untrusted_checkout as policy

cases := {
	"the head's commit": {"refs": ["github.event.pull_request.head.sha"], "want": {"github.event.pull_request.head.sha"}},
	"the head's branch": {"refs": ["github.event.pull_request.head.ref"], "want": {"github.event.pull_request.head.ref"}},
	"the smallest of two": {"refs": ["x", "github.head_ref", "github.event.number"], "want": {"github.event.number"}},
	"the pull request's number in a path": {
		"refs": ["refs/pull/${{ github.event.number }}/merge"],
		"want": {"refs/pull/${{ github.event.number }}/merge"},
	},
	"the pull request's own number": {
		"refs": ["github.event.pull_request.number"],
		"want": {"github.event.pull_request.number"},
	},
	"the merge commit": {
		"refs": ["github.event.pull_request.merge_commit_sha"],
		"want": {"github.event.pull_request.merge_commit_sha"},
	},
	"another case": {"refs": ["GitHub.Head_Ref"], "want": {"GitHub.Head_Ref"}},
	"the base": {"refs": ["github.sha"], "want": set()},
	"a value that no stranger can set": {
		"refs": ["github.head_ref"],
		"excludes": ["pull_request_target"],
		"want": set(),
	},
	"another event": {"refs": ["github.head_ref"], "events": ["pull_request"], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"checkouts": [checkout(tc)]}
	{ref | some f in found; some ref in {text.ref | some text in f.texts}; contains(f.message, $"`{ref}`")} == tc.want
}

test_finding if {
	found := policy.deny with input as {"checkouts": [checkout({"refs": ["github.head_ref"]})]}
	found == {{
		"code": "GH-WORKFLOW-TRIGGERS-3",
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"texts": {{"ref": "github.head_ref", "via": [], "conditions": []}},
		"message": concat("", [
			"`actions/checkout` fetches `github.head_ref` in a run that `pull_request_target` starts, ",
			"so a step that runs it runs a fork's code, in a run that can read the repository's secrets.",
		]),
	}}
}

checkout(tc) := {
	"file": "ci.yml",
	"line": 7,
	"job": "build",
	"refs": [{"ref": ref, "excludes": object.get(tc, "excludes", [])} | some ref in tc.refs],
	"events": [{"key": name, "name": name, "upstream": {"event": ""}} |
		some name in object.get(tc, "events", ["pull_request_target", "push"])
	],
}
