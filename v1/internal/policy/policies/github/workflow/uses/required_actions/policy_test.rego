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
	found := policy.deny with input as {
		"uses": uses,
		"unread": 0,
		"unread_workflows": 0,
		"folded": folded,
		"config": {"required_groups": tc.groups},
	}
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
	found := policy.deny with input as {
		"uses": [],
		"unread": 2,
		"unread_workflows": 1,
		"folded": folded,
		"config": {"required_groups": [["acme/lint"]]},
	}
	some f in found
	endswith(f.message, concat("", [
		"they miss `acme/lint`.",
		" The run didn't read 2 of the imports, which may use them.",
		" The run didn't read 1 of the workflows, which may use them.",
	]))
}
