package custom.regal.rules.style["no-comments_test"]

import data.custom.regal.rules.style["no-comments"] as rule

_lines(policy) := {violation.location.row | some violation in _report(policy)}

_report(policy) := report if {
	report := rule.report with input as regal.parse_module("policy.rego", policy)
		with data.internal.combined_config as {"rules": {"style": {"no-comments": {"level": "error"}}}}
}

test_comments_are_reported if {
	_lines(`package policy

# Explains the rule.
allow := true

deny := false # trailing
`) == {3, 6}
}

test_metadata_is_allowed if {
	_lines(`# METADATA
# title: Policy
package policy
`) == set()
}

test_regal_ignore_is_allowed_with_its_reason if {
	_lines(`package policy

# The reason.
# regal ignore:unresolved-reference
allow := data.other.allow
`) == set()
}
