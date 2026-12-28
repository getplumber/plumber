# METADATA
# title: Minimum approvals
# description: |
#   GitLab requires every approval rule that applies, so one rule covering
#   all protected branches is enough when it reaches the minimum. When none
#   does, each covering rule below it is a finding. A conditional rule (a
#   report or code owner rule) doesn't always apply, so it is never enough.
package gitlab.project.merge_request.minimum_approvals

_minimum := input.config.minimum_required_approvals

_enough if {
	some rule in input.rules
	rule.covers_protected_branches
	not rule.conditional
	rule.approvals_required >= _minimum
}

_subject(rule) := $"The merge request approval rule `{rule.name}`" if rule.name != ""

_subject(rule) := $"The unnamed merge request approval rule {rule.id}" if rule.name == ""

_approvals(1) := "1 approval"

_approvals(n) := $"{n} approvals" if n != 1

# METADATA
# title: Too few approvals
# entrypoint: true
# description: No rule covering all protected branches requires enough approvals (GL-PROJECT-MERGE-REQUEST-1).
deny contains {
	"code": "GL-PROJECT-MERGE-REQUEST-1",
	"file": "",
	"line": 0,
	"message": sprintf("%s requires %s, below the configured minimum of %d.", [
		_subject(rule),
		_approvals(rule.approvals_required),
		_minimum,
	]),
} if {
	not _enough
	some rule in input.rules
	rule.covers_protected_branches
	rule.approvals_required < _minimum
}
