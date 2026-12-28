package gitlab.project.merge_request.approval_settings_test

import data.gitlab.project.merge_request.approval_settings as policy

loose := {
	"prevent_approval_by_author": false,
	"prevent_approvals_by_committers": false,
	"prevent_editing_approval_rules_in_mr": false,
	"require_re_auth_to_approve": false,
	"behavior_when_commit_is_added": "keep_approvals",
}

strict := {
	"prevent_approval_by_author": true,
	"prevent_approvals_by_committers": true,
	"prevent_editing_approval_rules_in_mr": true,
	"require_re_auth_to_approve": true,
	"behavior_when_commit_is_added": "remove_all_approvals",
}

selective := {"behavior_when_commit_is_added": "remove_approvals_by_code_owners"}

every_clause := [
	"approval rules can be edited per merge request",
	"approvals are kept when a commit is added (expected: all removed)",
	"approving does not require re-authentication",
	"authors can approve their own merge requests",
	"committers can approve",
]

finding(clauses) := {
	"code": "GL-PROJECT-MERGE-REQUEST-2",
	"file": "",
	"line": 0,
	"message": $"Merge request approval settings do not match the policy: {concat(", ", clauses)}.",
}

test_approval_settings if {
	cases := [
		{"config": {}, "settings": loose, "want": set()},
		{"config": {"prevent_approval_by_author": false}, "settings": loose, "want": set()},
		{"config": strict, "settings": strict, "want": set()},
		{"config": strict, "settings": loose, "want": {finding(every_clause)}},
		{
			"config": {"prevent_approvals_by_committers": true}, "settings": loose,
			"want": {finding(["committers can approve"])},
		},
		{"config": selective, "settings": strict, "want": set()},
		{
			"config": strict, "settings": object.union(strict, selective),
			"want": {finding(["approvals are removed for code owners when a commit is added (expected: all removed)"])},
		},
	]
	every c in cases {
		policy.deny == c.want with input as {"config": c.config, "settings": c.settings}
	}
}
