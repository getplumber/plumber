package plumber_test

import data.plumber

# The inputs of testdata/inputs.yaml, which opa test loads as data next to
# the policy.
# regal ignore:unresolved-reference
inputs := plumber.testdata

summary(deny) := {[f.code, f.control, f.line] | some f in deny}

test_one_control if {
	deny := plumber.deny with input as inputs.one_control
	summary(deny) == {["ISSUE-102", "container", 9]}
}

test_config_reaches_policy if {
	deny := plumber.deny with input as inputs.config_reaches_policy
	summary(deny) == {["ISSUE-103", "container", 9]}
}

test_two_checks if {
	other := {{"code": "ISSUE-OTHER", "line": 7}}

	# regal ignore:unresolved-reference
	deny := plumber.deny with input as inputs.two_checks with data.github.actions.container.other_check.deny as other
	summary(deny) == {["ISSUE-102", "container", 9], ["ISSUE-OTHER", "container", 7]}
}

test_no_controls if {
	deny := plumber.deny with input as inputs.no_controls
	deny == set()
}

test_gitlab if {
	deny := plumber.deny with input as inputs.gitlab
	summary(deny) == {["ISSUE-102", "container", 3]}
}

test_other_analyzer_controls if {
	deny := plumber.deny with input as inputs.other_analyzer_controls
	deny == set()
}
