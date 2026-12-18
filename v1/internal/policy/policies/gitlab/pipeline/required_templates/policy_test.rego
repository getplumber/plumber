package gitlab.pipeline.required_templates_test

import data.gitlab.pipeline.required_templates as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_met_and_overridden if {
	deny := policy.deny with input as inputs
		with input.config.required_groups as [["templates/go/go", "Jobs/SAST.gitlab-ci"]]
	deny == {{
		"code": "ISSUE-406",
		"file": ".gitlab-ci.yml",
		"line": 4,
		"job": "go-build",
		"message": "Job `go-build` redefines `script`, `stage` of the required template `templates/go/go`.",
	}}
}

test_missing if {
	deny := policy.deny with input as inputs
		with input.config.required_groups as [["a", "Jobs/SAST.gitlab-ci"], ["c/sast/sast"]]
	deny == {{
		"code": "ISSUE-405",
		"file": ".gitlab-ci.yml",
		"line": 0,
		"message": "The pipeline includes none of the required templates: it misses `a`, or `c/sast/sast`.",
	}}
}

test_no_requirement if {
	deny := policy.deny with input as inputs with input.config as {}
	deny == set()
}
