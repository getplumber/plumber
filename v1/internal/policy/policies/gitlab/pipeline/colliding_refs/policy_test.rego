package gitlab.pipeline.colliding_refs_test

import data.gitlab.pipeline.colliding_refs as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_colliding_refs if {
	deny := policy.deny with input as inputs
	deny == {
		{
			"code": "ISSUE-402",
			"file": "ci/scan.yml",
			"line": 3,
			"message": concat("", [
				"The include `gitlab.com/c/scan/scan@v1` pins the ref `v1`, ",
				"which resolves as both a tag and a branch in the source project.",
			]),
		},
		{
			"code": "ISSUE-402",
			"file": ".gitlab-ci.yml",
			"line": 0,
			"message": concat("", [
				"The include `/t.yml` pins the ref `main`, ",
				"which resolves as both a tag and a branch in the source project.",
			]),
		},
	}
}
