package gitlab.project.merge_request.approval_coverage_test

import data.gitlab.project.merge_request.approval_coverage as policy

finding(defined) := {
	"code": "GL-PROJECT-MERGE-REQUEST-3",
	"file": "",
	"line": 0,
	"message": $"No merge request approval rule applies to all protected branches ({defined} defined).",
}

rule(covers, conditional) := {"covers_protected_branches": covers, "conditional": conditional}

test_approval_coverage if {
	cases := [
		{"rules": [], "want": {finding(0)}},
		{"rules": [rule(true, true)], "want": {finding(1)}},
		{"rules": [rule(false, false)], "want": {finding(1)}},
		{"rules": [rule(false, false), rule(true, false)], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {"rules": c.rules}
	}
}
