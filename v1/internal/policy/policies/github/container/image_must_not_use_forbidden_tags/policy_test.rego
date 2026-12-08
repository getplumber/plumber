package github.container.image_must_not_use_forbidden_tags_test

import data.github.container.image_must_not_use_forbidden_tags as policy

# The inputs of testdata/inputs.yaml, which opa test loads as data next to
# the policy.
# regal ignore:unresolved-reference
inputs := policy.testdata

summary(deny) := {[f.code, f.job, f.file, f.line, f.image] | some f in deny}

test_container_forbidden_tag if {
	deny := policy.deny with input as inputs.container_forbidden_tag
	summary(deny) == {
		["ISSUE-102", "build", ".github/workflows/ci.yml", 9, "node:latest"],
		["ISSUE-103", "build", ".github/workflows/ci.yml", 9, "node:latest"],
	}
}

test_container_pinned if {
	deny := policy.deny with input as inputs.container_pinned
	summary(deny) == set()
}

test_docker_step if {
	deny := policy.deny with input as inputs.docker_step
	summary(deny) == {["ISSUE-103", "build", ".github/workflows/ci.yml", 10, "alpine:3"]}
}

test_expression if {
	deny := policy.deny with input as inputs.expression
	summary(deny) == set()
}

test_matrix if {
	deny := policy.deny with input as inputs.matrix
	summary(deny) == {
		["ISSUE-102", "build", ".github/workflows/ci.yml", 12, "node:latest"],
		["ISSUE-103", "build", ".github/workflows/ci.yml", 12, "node:latest"],
	}
}

test_empty_container if {
	deny := policy.deny with input as inputs.empty_container
	summary(deny) == set()
}

test_no_image if {
	deny := policy.deny with input as inputs.no_image
	summary(deny) == set()
}
