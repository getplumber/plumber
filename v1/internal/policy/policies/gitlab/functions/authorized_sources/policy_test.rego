package gitlab.functions.authorized_sources_test

import data.gitlab.functions.authorized_sources as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_untrusted_functions if {
	deny := policy.deny with input as inputs.functions
	{[f.job, f.file, f.line] | some f in deny} == {
		["other_group", ".gitlab-ci.yml", 9],
		["other_host", ".gitlab-ci.yml", 11],
		["variable", ".gitlab-ci.yml", 13],
		["dot", ".gitlab-ci.yml", 15],
		["encoded", ".gitlab-ci.yml", 17],
		["unreadable", "templates/run.yml", 3],
	}
}

test_finding if {
	deny := policy.deny with input as inputs.functions
	some f in deny
	f.job == "other_group"
	f.code == "ISSUE-415"
	f.message == "Job `other_group` uses the function `registry.gitlab.com/other/greet:1` from an untrusted source."
}

test_same_group_off if {
	deny := policy.deny with input as inputs.functions with input.config.trust_same_group_functions as false
	{"same_group", "web_host"} - {f.job | some f in deny} == set()
}

test_offline if {
	deny := policy.deny with input as object.remove(inputs.functions, {"project"})
	"same_group" in {f.job | some f in deny}
}

test_empty_group if {
	deny := policy.deny with input as inputs.functions with input.project.path as ""
	"same_group" in {f.job | some f in deny}
}
