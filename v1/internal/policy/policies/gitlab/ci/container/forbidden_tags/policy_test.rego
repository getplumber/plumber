package gitlab.ci.container.forbidden_tags_test

import data.gitlab.ci.container.forbidden_tags as policy

# The inputs of testdata/inputs.yaml, which opa test loads as data next to
# the policy.
# regal ignore:unresolved-reference
inputs := policy.testdata

summary(deny) := {[f.code, f.job, f.line, f.image, f.tag] | some f in deny}

test_job_forbidden_tag if {
	deny := policy.deny with input as inputs.job_forbidden_tag
	summary(deny) == {
		["ISSUE-102", "build", 3, "node:latest", "latest"],
		["ISSUE-103", "build", 3, "node:latest", "latest"],
	}
}

test_default_image if {
	deny := policy.deny with input as inputs.default_image
	summary(deny) == {["ISSUE-103", "build", 2, "ruby:3", "3"]}
}

test_default_not_taken if {
	deny := policy.deny with input as inputs.default_not_taken
	summary(deny) == set()
}

test_unresolved_with_image if {
	deny := policy.deny with input as inputs.unresolved_with_image
	summary(deny) == {["ISSUE-103", "build", 3, "node:22", "22"]}
}

test_untagged if {
	deny := policy.deny with input as inputs.untagged
	summary(deny) == {
		["ISSUE-102", "build", 3, "node", "latest"],
		["ISSUE-103", "build", 3, "node", "latest"],
	}
}

test_variable if {
	deny := policy.deny with input as inputs.variable
	summary(deny) == set()
}

test_no_image if {
	deny := policy.deny with input as inputs.no_image
	summary(deny) == set()
}

test_file_of_the_image if {
	deny := policy.deny with input as inputs.files
	{[f.job, f.file] | some f in deny} == {
		["own", "b.yml"],
		["default", "base.yml"],
		["job-file", "a.yml"],
		["gone", ".gitlab-ci.yml"],
	}
}
