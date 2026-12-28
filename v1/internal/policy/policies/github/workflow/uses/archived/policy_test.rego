package github.workflow.uses.archived_test

import data.github.workflow.uses.archived as policy

cases := {
	"archived": {"repositories": {"acme/a": {"isArchived": true}}, "codes": {"GH-WORKFLOW-USES-4"}},
	"maintained": {"repositories": {"acme/a": {"isArchived": false}}, "codes": set()},
	"not read": {"repositories": {}, "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"references": [step], "repositories": tc.repositories}
	{f.code | some f in found} == tc.codes
}

test_finding if {
	found := policy.deny with input as {"references": [step], "repositories": {"acme/a": {"isArchived": true}}}
	found == {{
		"code": "GH-WORKFLOW-USES-4",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"message": "Job `build` uses the action `acme/a@v1`, whose repository is archived: it gets no more security fixes.",
	}}
}

step := {
	"uses": "acme/a@v1", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
	"repository": "acme/a",
}
