# METADATA
# title: Approval coverage
# description: |
#   At least one approval rule must apply to every protected branch: a rule
#   on all protected branches, or on all branches. A conditional rule (a
#   report or code owner rule) doesn't always apply, so it doesn't count.
package gitlab.project.merge_request.approval_coverage

_covered if {
	some rule in input.rules
	rule.covers_protected_branches
	not rule.conditional
}

# METADATA
# title: Protected branches without an approval rule
# entrypoint: true
# description: No approval rule applies to all protected branches (GL-PROJECT-MERGE-REQUEST-3).
deny contains {
	"code": "GL-PROJECT-MERGE-REQUEST-3",
	"file": "",
	"line": 0,
	"message": $"No merge request approval rule applies to all protected branches ({count(input.rules)} defined).",
} if {
	not _covered
}
