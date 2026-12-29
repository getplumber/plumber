package github.workflow.uses.pinned_by_sha_test

import data.github.workflow.uses.pinned_by_sha as policy

sha := "b4ffde65f46336ab88eb53be808477a3936bae11"

tag := {"name": "v1"}

cases := {
	"a tag": {"ref": "v1", "revision": {}, "codes": {"GH-WORKFLOW-USES-3"}},
	"no ref": {"ref": "", "revision": {}, "codes": {"GH-WORKFLOW-USES-3"}},
	"a commit": {"ref": sha, "revision": {}, "codes": set()},
	"an immutable release": {
		"ref": "v1", "revision": {"tag": tag, "release": {"immutable": true}},
		"codes": set(),
	},
	"a release that can change": {
		"ref": "v1", "revision": {"tag": tag, "release": {"immutable": false}},
		"codes": {"GH-WORKFLOW-USES-3"},
	},
	"a tag with no release": {
		"ref": "v1", "revision": {"tag": tag},
		"codes": {"GH-WORKFLOW-USES-3"},
	},
	"an immutable release, and a branch of the same name": {
		"ref": "v1", "revision": {"tag": tag, "branch": tag, "release": {"immutable": true}},
		"codes": {"GH-WORKFLOW-USES-3"},
	},
}

test_deny[name] if {
	some name, tc in cases
	ref := object.union(step, {"ref": tc.ref, "commit_sha": tc.ref == sha})
	given := input_of(ref, {"revisions": {"acme/a@v1": tc.revision}})
	found := policy.deny with input as given
	{f.code | some f in found} == tc.codes
}

trusted_cases := {
	"the owner": {"owners": ["acme"], "name": "acme/a", "want": 0},
	"another owner": {"owners": ["acm"], "name": "acme/a", "want": 1},
	"a repository": {"owners": ["acme/a"], "name": "acme/a/setup", "want": 0},
	"the repository itself": {"owners": ["acme/a"], "name": "acme/a", "want": 0},
	"a repository whose name starts the same": {"owners": ["acme/a"], "name": "acme/ab", "want": 1},
}

test_trusted[name] if {
	some name, tc in trusted_cases
	given := input_of(object.union(step, {"name": tc.name}), {"config": {"trusted_owners": tc.owners}})
	found := policy.deny with input as given
	count(found) == tc.want
}

lockfile_cases := {
	"locked": {"entry": {"acme/a@v1": true}, "own": true, "workflow": false, "gaps": set()},
	"not listed": {
		"entry": {}, "own": true, "workflow": false,
		"gaps": {", which the workflow lockfile doesn't list"},
	},
	"a workflow of another repository": {
		"entry": {}, "own": false, "workflow": false,
		"gaps": {""},
	},
	"a call": {
		"entry": {"acme/a@v1": true}, "own": true, "workflow": true,
		"gaps": {", which workflow lockfiles don't cover"},
	},
}

test_lockfile[name] if {
	some name, tc in lockfile_cases
	given := input_of(object.union(step, {"workflow": tc.workflow}), {
		"lockfile": {"workflows": {"ci.yml": tc.entry}, "dependencies": {"acme/a@v1": true}},
		"callers": {"ci.yml": [{"workflow": "ci.yml", "own": tc.own, "via": [], "anchor": ""}]},
	})
	found := policy.deny with input as given
	{gap | some f in found; gap := trim_suffix(split(f.message, "mutable ref")[1], ". Pin it to a commit SHA.")} == tc.gaps
}

test_finding if {
	found := policy.deny with input as input_of(step, {})
	found == {{
		"code": "GH-WORKFLOW-USES-3",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"refs": ["acme/a@v1"],
		"message": "Job `build` uses the action `acme/a@v1` with a mutable ref. Pin it to a commit SHA.",
	}}
}

step := {
	"uses": "acme/a@v1", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
	"local": false, "commit_sha": false,
	"name": "acme/a", "owner": "acme", "repository": "acme/a", "ref": "v1", "revision": "acme/a@v1",
}

input_of(ref, changes) := object.union(
	{
		"references": [ref], "revisions": {}, "callers": {},
		"repository": "me/app", "config": {"trusted_owners": []},
	},
	changes,
)
