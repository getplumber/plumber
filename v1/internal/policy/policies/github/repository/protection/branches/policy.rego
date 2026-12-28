# METADATA
# title: Protected branches
# description: |
#   The default branch and the branches matching name_patterns must be
#   protected, by a branch protection rule or by a ruleset, and what the two
#   enforce together must meet the settings.
package github.repository.protection.branches

import data.lib.protection

_scoped := protection.scoped({b.name | some b in input.branches}, input.default_branch, input.config)

_unprotected(branch) if {
	branch.refUpdateRule == null
	branch.rules == []
}

# METADATA
# title: Unprotected branch
# entrypoint: true
# description: A branch that must be protected has no protection (GH-REPOSITORY-PROTECTION-1).
deny contains {
	"code": "GH-REPOSITORY-PROTECTION-1",
	"file": "",
	"line": 0,
	"message": protection.unprotected_message(branch.name),
} if {
	some branch in input.branches
	branch.name in _scoped
	_unprotected(branch)
}

# METADATA
# title: Non-compliant branch protection
# description: The protection of a branch misses a setting (GH-REPOSITORY-PROTECTION-2).
deny contains {
	"code": "GH-REPOSITORY-PROTECTION-2",
	"file": "",
	"line": 0,
	"message": protection.non_compliant_message(branch.name, reasons),
} if {
	some branch in input.branches
	branch.name in _scoped
	not _unprotected(branch)
	reasons := array.concat(
		["force push is allowed" | _force_push(branch)],
		["code owner approval is not required" | _no_code_owners(branch)],
	)
	reasons != []
}

_force_push(branch) if {
	not input.config.allow_force_push
	not _blocks_force_push(branch)
}

_blocks_force_push(branch) if branch.refUpdateRule.allowsForcePushes == false

_blocks_force_push(branch) if {
	some rule in branch.rules
	rule.type == "NON_FAST_FORWARD"
}

_no_code_owners(branch) if {
	input.config.code_owner_approval_required
	not _code_owners(branch)
}

_code_owners(branch) if branch.refUpdateRule.requiresCodeOwnerReviews

_code_owners(branch) if {
	some rule in branch.rules
	rule.parameters.requireCodeOwnerReview
}
