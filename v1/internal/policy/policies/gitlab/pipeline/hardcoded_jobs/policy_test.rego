package gitlab.pipeline.hardcoded_jobs_test

import data.gitlab.pipeline.hardcoded_jobs as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_hardcoded_jobs if {
	deny := policy.deny with input as inputs.jobs
	{[f.code, f.job, f.file, f.line] | some f in deny} == {
		["ISSUE-401", "build", ".gitlab-ci.yml", 1],
		["ISSUE-401", "lint", "ci/lint.yml", 3],
	}
}

test_message if {
	deny := policy.deny with input as inputs.jobs
	{f.message | some f in deny; f.job == "build"} == {
		"Job `build` is defined in the project CI configuration, not in an included template or component.",
	}
}
