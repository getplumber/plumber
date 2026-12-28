# METADATA
# title: Protected tags
# description: |
#   Tags in use must be protected by active rulesets: updates and deletions
#   blocked, and creation restricted when require_creation_restricted is
#   set. With no patterns, rulesets on all tags must do it; otherwise each
#   pattern that an existing tag matches, or that a workflow runs on, must
#   be covered.
package github.repository.protection.tags

import data.lib.protection

_kinds := protection.required(input.config.require_creation_restricted)

_protection := {"UPDATE": "update", "DELETION": "deletion", "CREATION": "creation"}

_rules := [rule |
	some ruleset in input.rulesets
	ruleset.enforcement == "ACTIVE"
	rule := {
		"names": ruleset.names,
		"include": ruleset.include,
		"exclude": ruleset.exclude,
		"protects": {_protection[r.type] | some r in ruleset.rules},
	}
]

_triggered[pattern] := set() if {
	some on in input.triggers
	some pattern in on.push.tags
	pattern in input.patterns
}

_runs_on_tags if {
	some on in input.triggers
	on.push.tags
}

_runs_on_tags if {
	some on in input.triggers
	on.push["tags-ignore"]
}

_runs_on_tags if {
	some on in input.triggers
	on.release
}

_all_in_use if input.tags != []

_all_in_use if _runs_on_tags

# METADATA
# title: Unprotected tag pattern
# entrypoint: true
# description: A tag pattern in use isn't fully protected (GH-REPOSITORY-PROTECTION-3).
deny contains {
	"code": "GH-REPOSITORY-PROTECTION-3",
	"file": "",
	"line": 0,
	"message": message,
} if {
	in_use := object.union(_triggered, protection.in_use(input.patterns, input.tags))
	some message in protection.pattern_messages(in_use, _rules, _kinds)
}

# METADATA
# title: Tags not protected on all tags
# description: With no patterns, no ruleset on all tags protects them (GH-REPOSITORY-PROTECTION-3).
deny contains {
	"code": "GH-REPOSITORY-PROTECTION-3",
	"file": "",
	"line": 0,
	"message": message,
} if {
	input.patterns == []
	_all_in_use
	some message in protection.all_messages("~ALL", _rules, _kinds)
}
