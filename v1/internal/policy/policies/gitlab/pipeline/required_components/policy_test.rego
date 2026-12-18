package gitlab.pipeline.required_components_test

import data.gitlab.pipeline.required_components as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_met_and_overridden if {
	deny := policy.deny with input as inputs
		with input.config.required_groups as [["c/go/go", "c/sast/sast"]]
	deny == {{
		"code": "ISSUE-409",
		"file": ".gitlab-ci.yml",
		"line": 4,
		"job": "go-build",
		"message": "Job `go-build` redefines `script`, `stage` of the required component `c/go/go`.",
	}}
}

test_missing if {
	deny := policy.deny with input as inputs
		with input.config.required_groups as [["a", "c/sast/sast"], ["Jobs/SAST.gitlab-ci"]]
	deny == {{
		"code": "ISSUE-408",
		"file": ".gitlab-ci.yml",
		"line": 0,
		"message": "The pipeline includes none of the required components: it misses `a`, or `Jobs/SAST.gitlab-ci`.",
	}}
}

test_no_requirement if {
	deny := policy.deny with input as inputs with input.config as {}
	deny == set()
}
