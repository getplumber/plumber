package github.workflow.uses.colliding_refs_test

import data.github.workflow.uses.colliding_refs as policy

cases := {
	"a tag and a branch": {
		"revision": {"tag": {"commit": "a"}, "branch": {"commit": "b"}},
		"codes": {"GH-WORKFLOW-USES-1"},
	},
	"a tag": {"revision": {"tag": {"commit": "a"}}, "codes": set()},
	"a branch": {"revision": {"branch": {"commit": "b"}}, "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as input_of(tc.revision, {})
	{f.code | some f in found} == tc.codes
}

message_cases := {
	"no lockfile": {"lockfile": {}, "branch": "b", "end": "a branch of its repository."},
	"locked": {"lockfile": locks, "branch": "b", "end": "Take the workflow out of the lockfile and pin the commit SHA."},
	"locked, at the same commit": {"lockfile": locks, "branch": "a", "end": "a branch of its repository."},
}

test_message[name] if {
	some name, tc in message_cases
	found := policy.deny with input as input_of({"tag": {"commit": "a"}, "branch": {"commit": tc.branch}}, tc.lockfile)
	some f in found
	startswith(f.message, "Job `build` uses the action `acme/a@v1`, whose ref is both a tag and ")
	endswith(f.message, tc.end)
}

test_finding if {
	found := policy.deny with input as input_of({"tag": {"commit": "a"}, "branch": {"commit": "b"}}, {})
	{[f.code, f.file, f.line, f.job] | some f in found} == {["GH-WORKFLOW-USES-1", "ci.yml", 5, "build"]}
}

locks := {"workflows": {"ci.yml": {"acme/a@v1": true}}, "dependencies": {"acme/a@v1": true}}

input_of(revision, lockfile) := {
	"references": [{
		"uses": "acme/a@v1", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
		"revision": "acme/a@v1",
	}],
	"revisions": {"acme/a@v1": revision},
	"lockfile": lockfile,
	"callers": {"ci.yml": [{"workflow": "ci.yml", "via": [], "anchor": ""}]},
}
