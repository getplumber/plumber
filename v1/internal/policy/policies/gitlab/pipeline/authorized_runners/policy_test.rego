package gitlab.pipeline.authorized_runners_test

import data.gitlab.pipeline.authorized_runners as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_authorized_runners if {
	deny := policy.deny with input as inputs
	deny == {
		{
			"code": "ISSUE-511",
			"file": ".gitlab-ci.yml",
			"line": 4,
			"job": "deploy",
			"message": "Job `deploy` asks for the runner label `shared`, which satisfies no authorized runner.",
		},
		{
			"code": "ISSUE-512",
			"file": "ci/release.yml",
			"line": 9,
			"job": "release",
			"message": concat("", [
				"Job `release` asks for the runner label `$POOL`, ",
				"whose expressions decide whether it is an authorized runner.",
			]),
		},
	}
}

test_no_verdict if policy.deny == set() with input as {"config": {"verdicts": []}}
