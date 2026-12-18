package gitlab.pipeline.unsafe_variable_expansion_test

import data.gitlab.pipeline.unsafe_variable_expansion as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_unsafe_expansion if {
	deny := policy.deny with input as inputs.scripts
	{[f.code, f.job, f.file, f.line] | some f in deny} == {
		["ISSUE-204", "eval", ".gitlab-ci.yml", 4],
		["ISSUE-204", "block", "ci/a.yml", 8],
		["ISSUE-204", "two", ".gitlab-ci.yml", 11],
		["ISSUE-204", "dot", ".gitlab-ci.yml", 13],
	}
}

test_each_variable_of_a_line if {
	deny := policy.deny with input as inputs.scripts
	line := "echo \"$CI_COMMIT_MESSAGE\" && source \"./ci/$CI_COMMIT_REF_NAME.sh\""
	{f.message | some f in deny; f.job == "two"} == {
		$"Job `two` expands `$CI_COMMIT_MESSAGE` in a script line: `{line}`.",
		$"Job `two` expands `$CI_COMMIT_REF_NAME` in a script line: `{line}`.",
	}
}

test_no_allowed_patterns if {
	deny := policy.deny with input as inputs.scripts with input.config.allowed_patterns as []
	"safe" in {f.job | some f in deny}
}
