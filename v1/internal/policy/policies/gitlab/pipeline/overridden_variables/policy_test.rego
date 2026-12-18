package gitlab.pipeline.overridden_variables_test

import data.gitlab.pipeline.overridden_variables as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_overridden_variables if {
	deny := policy.deny with input as inputs.overrides
	{[f.code, object.get(f, "job", ""), f.file, f.line] | some f in deny} == {
		["ISSUE-205", "", ".gitlab-ci.yml", 2],
		["ISSUE-205", "own", "ci/own.yml", 3],
	}
}

root := "The root `variables:` keyword of the CI configuration"

test_messages if {
	deny := policy.deny with input as inputs.overrides
	{f.message | some f in deny} == {
		$"{root} overrides the controlled variable `DAST_DISABLED` with \"true\".",
		"Job `own` overrides the controlled variable `SAST_DISABLED` with \"true\".",
	}
}
