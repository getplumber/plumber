package gitlab.pipeline.debug_trace_test

import data.gitlab.pipeline.debug_trace as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_debug_trace if {
	deny := policy.deny with input as inputs.debug
	{[f.code, object.get(f, "job", ""), f.file, f.line] | some f in deny} == {
		["ISSUE-203", "", ".gitlab-ci.yml", 2],
		["ISSUE-203", "on", ".gitlab-ci.yml", 7],
		["ISSUE-203", "one", "ci/a.yml", 3],
	}
}

test_messages if {
	deny := policy.deny with input as inputs.debug
	{f.message | some f in deny} == {
		"The root `variables:` keyword of the CI configuration sets the debug variable `CI_DEBUG_SERVICES` to \"true\".",
		"Job `on` sets the debug variable `ci_debug_trace` to \" Yes \".",
		"Job `one` sets the debug variable `CI_DEBUG_TRACE` to \"1\".",
	}
}

test_no_forbidden_variables if {
	deny := policy.deny with input as inputs.debug with input.config as {}
	deny == set()
}
