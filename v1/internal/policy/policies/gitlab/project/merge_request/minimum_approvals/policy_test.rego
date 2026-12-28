package gitlab.project.merge_request.minimum_approvals_test

import data.gitlab.project.merge_request.minimum_approvals as policy

rule(name, approvals, covers) := {
	"id": 1,
	"name": name,
	"approvals_required": approvals,
	"covers_protected_branches": covers,
	"conditional": false,
}

coverage_check(approvals) := object.union(rule("Coverage-Check", approvals, true), {"conditional": true})

finding(subject, approvals) := {
	"code": "GL-PROJECT-MERGE-REQUEST-1",
	"file": "",
	"line": 0,
	"message": $"{subject} requires {approvals}, below the configured minimum of 2.",
}

test_minimum_approvals if {
	cases := [
		{"rules": [], "want": set()},
		{"rules": [rule("Sec", 2, true)], "want": set()},
		{"rules": [rule("Sec", 0, false)], "want": set()},
		{"rules": [rule("Sec", 1, true)], "want": {finding("The merge request approval rule `Sec`", "1 approval")}},
		{
			"rules": [rule("", 0, true), object.union(rule("", 0, true), {"id": 2})],
			"want": {
				finding("The unnamed merge request approval rule 1", "0 approvals"),
				finding("The unnamed merge request approval rule 2", "0 approvals"),
			},
		},
		{"rules": [coverage_check(2)], "want": set()},
		{
			"rules": [rule("All", 0, true), coverage_check(2)],
			"want": {finding("The merge request approval rule `All`", "0 approvals")},
		},
		{
			"rules": [coverage_check(1)],
			"want": {finding("The merge request approval rule `Coverage-Check`", "1 approval")},
		},
		{"rules": [rule("All", 2, true), coverage_check(1)], "want": set()},
		{"rules": [rule("All", 1, true), rule("Sec", 3, true)], "want": set()},
		{
			"rules": [rule("All", 1, true), rule("Sec", 0, true), rule("Dev", 5, false)],
			"want": {
				finding("The merge request approval rule `All`", "1 approval"),
				finding("The merge request approval rule `Sec`", "0 approvals"),
			},
		},
	]
	every c in cases {
		policy.deny == c.want with input as {"rules": c.rules, "config": {"minimum_required_approvals": 2}}
	}
}
