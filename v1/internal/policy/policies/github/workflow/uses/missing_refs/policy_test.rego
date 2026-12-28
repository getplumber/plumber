package github.workflow.uses.missing_refs_test

import data.github.workflow.uses.missing_refs as policy

sha := "b4ffde65f46336ab88eb53be808477a3936bae11"

cases := {
	"no such object": {"ref": sha, "revision": {}, "codes": {"GH-WORKFLOW-USES-6"}},
	"a commit": {"ref": sha, "revision": {"object": {"__typename": "Commit"}}, "codes": set()},
	"an annotated tag": {"ref": sha, "revision": {"object": {"__typename": "Tag"}}, "codes": set()},
	"a file": {"ref": sha, "revision": {"object": {"__typename": "Blob"}}, "codes": {"GH-WORKFLOW-USES-6"}},
	"a branch with that name": {"ref": sha, "revision": {"branch": {}}, "codes": set()},
	"a tag with that name": {"ref": sha, "revision": {"tag": {}}, "codes": set()},
	"a tag that doesn't exist": {"ref": "v1", "revision": {}, "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"references": [step(tc.ref)], "revisions": {"acme/a": tc.revision}}
	{f.code | some f in found} == tc.codes
}

test_not_read if {
	found := policy.deny with input as {"references": [step(sha)], "revisions": {}}
	found == set()
}

test_finding if {
	revision := {}
	found := policy.deny with input as {"references": [step(sha)], "revisions": {"acme/a": revision}}
	found == {{
		"code": "GH-WORKFLOW-USES-6",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"message": $"Job `build` uses the action `acme/a@{sha}`, but its repository has no such commit.",
	}}
}

step(ref) := {
	"uses": $"acme/a@{ref}", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
	"commit_sha": ref == sha, "revision": "acme/a",
}
