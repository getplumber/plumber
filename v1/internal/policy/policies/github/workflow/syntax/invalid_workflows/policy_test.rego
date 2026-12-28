package github.workflow.syntax.invalid_workflows_test

import data.github.workflow.syntax.invalid_workflows as policy

cases := {
	"an invalid file": {
		"workflows": [{"file": "ci.yml", "error": "yaml: line 3: found a tab"}],
		"want": {{
			"code": "GH-WORKFLOW-SYNTAX-1",
			"file": "ci.yml",
			"line": 0,
			"message": "The file isn't a valid workflow, so GitHub doesn't run it: yaml: line 3: found a tab.",
		}},
	},
	"none": {"workflows": [], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"workflows": tc.workflows}
	found == tc.want
}
