# METADATA
# title: Approval settings
# description: |
#   Each approval setting the policy asks for must be on in the project, and
#   what happens to approvals when a commit is added must be at least as
#   strict as asked. A setting left out or false asks for nothing.
package gitlab.project.merge_request.approval_settings

_clauses := {
	"prevent_approval_by_author": "authors can approve their own merge requests",
	"prevent_approvals_by_committers": "committers can approve",
	"prevent_editing_approval_rules_in_mr": "approval rules can be edited per merge request",
	"require_re_auth_to_approve": "approving does not require re-authentication",
}

_behaviors := {
	"keep_approvals": {"rank": 1, "label": "kept"},
	"remove_approvals_by_code_owners": {"rank": 2, "label": "removed for code owners"},
	"remove_all_approvals": {"rank": 3, "label": "all removed"},
}

_deviations contains clause if {
	some key, clause in _clauses
	input.config[key]
	not input.settings[key]
}

_deviations contains $"approvals are {actual.label} when a commit is added (expected: {wanted.label})" if {
	actual := _behaviors[input.settings.behavior_when_commit_is_added]
	wanted := _behaviors[input.config.behavior_when_commit_is_added]
	wanted.rank > actual.rank
}

# METADATA
# title: Non-compliant approval settings
# entrypoint: true
# description: The approval settings of the project fall short of the policy (GL-PROJECT-MERGE-REQUEST-2).
deny contains {
	"code": "GL-PROJECT-MERGE-REQUEST-2",
	"file": "",
	"line": 0,
	"message": $"Merge request approval settings do not match the policy: {concat(", ", _deviations)}.",
} if {
	_deviations != set()
}
