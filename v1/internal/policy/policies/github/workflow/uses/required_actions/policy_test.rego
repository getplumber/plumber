package github.workflow.uses.required_actions_test

import data.github.workflow.uses.required_actions as policy

uses := ["acme/ci/.github/workflows/scan.yml", "acme/lint", "acme/sast-fork"]

folded := {
	"Acme/CI": "acme/ci",
	"acme/lint": "acme/lint",
	"acme/lint@v1": "acme/lint@v1",
	"acme/sast": "acme/sast",
}

cases := {
	"every entry of a group": {"groups": [["acme/sast"], ["Acme/CI", "acme/lint"]], "want": set()},
	"an entry of a group missing": {"groups": [["acme/lint", "acme/sast"]], "want": {"`acme/sast`"}},
	"an entry with a ref": {"groups": [["acme/lint@v1"]], "want": {"`acme/lint@v1`"}},
	"no requirement": {"groups": [], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	config := {"required_groups": tc.groups}
	found := policy.deny with input as {"uses": uses, "unread": 0, "folded": folded, "config": config}
	found == {{
		"code": "GH-WORKFLOW-USES-2",
		"file": "",
		"line": 0,
		"message": $"The workflows use none of the required actions and reusable workflows: they miss {missing}.",
	} |
		some missing in tc.want
	}
}

test_unread if {
	config := {"required_groups": [["acme/lint"]]}
	found := policy.deny with input as {"uses": [], "unread": 2, "folded": folded, "config": config}
	some f in found
	endswith(f.message, "they miss `acme/lint`. The run didn't read 2 of the imports, which may use them.")
}
