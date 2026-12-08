package plumber_test

import data.plumber

# The inputs of testdata/inputs.yaml, which opa test loads as data next to
# the policy.
# regal ignore:unresolved-reference
inputs := plumber.testdata

summary(deny) := {[f.code, f.control, f.line] | some f in deny}

test_one_control if {
	deny := plumber.deny with input as inputs.one_control
	summary(deny) == {["ISSUE-102", "container.image_must_not_use_forbidden_tags", 9]}
}

test_config_reaches_policy if {
	deny := plumber.deny with input as inputs.config_reaches_policy
	summary(deny) == {["ISSUE-103", "container.image_must_not_use_forbidden_tags", 9]}
}

test_no_controls if {
	deny := plumber.deny with input as inputs.no_controls
	deny == set()
}

test_gitlab if {
	deny := plumber.deny with input as inputs.gitlab
	summary(deny) == {["ISSUE-102", "container.image_must_not_use_forbidden_tags", 3]}
}

test_other_provider_controls if {
	deny := plumber.deny with input as inputs.other_provider_controls
	deny == set()
}
