# METADATA
# title: Protected tags
# description: |
#   Tags in use must be protected: updates and deletions blocked, and
#   creation restricted to Maintainers when require_creation_restricted is
#   set. With no patterns, one rule on all tags must do it; otherwise each
#   pattern that an existing tag matches must be covered. Every GitLab
#   protected tag blocks updates and deletions.
package gitlab.project.protection.tags

import data.lib.protection

_kinds := protection.required(input.config.require_creation_restricted)

_rules := [r |
	some rule in input.rules
	r := {
		"names": [rule.pattern],
		"include": [rule.pattern],
		"exclude": [],
		"protects": _protects(rule.create_levels),
	}
]

_protects(levels) := {"update", "deletion"} if _open(levels)

_protects(levels) := {"update", "deletion", "creation"} if not _open(levels)

_open(levels) if {
	some level in levels
	level > 0
	level < 40
}

_runs_on_tags if {
	some job in input.jobs
	"tags" in job.only
}

_runs_on_tags if {
	some job in input.jobs
	some rule in job.rules
	rule.when != "never"
	_positive(rule["if"])
}

_positive(condition) if {
	some m in regex.find_all_string_submatch_n(
		`(!?)\$(?:\{CI_COMMIT_TAG\}|CI_COMMIT_TAG\b)(\s*(==|!=)\s*(null|""|''))?`,
		condition, -1,
	)
	m[1] == ""
	m[3] != "=="
}

_all_in_use if input.tags != []

_all_in_use if _runs_on_tags

# METADATA
# title: Unprotected tag pattern
# entrypoint: true
# description: A tag pattern in use isn't fully protected (GL-PROJECT-PROTECTION-3).
deny contains {
	"code": "GL-PROJECT-PROTECTION-3",
	"file": "",
	"line": 0,
	"message": message,
} if {
	some message in protection.pattern_messages(protection.in_use(input.patterns, input.tags), _rules, _kinds)
}

# METADATA
# title: Tags not protected on all tags
# description: With no patterns, no rule on all tags protects them (GL-PROJECT-PROTECTION-3).
deny contains {
	"code": "GL-PROJECT-PROTECTION-3",
	"file": "",
	"line": 0,
	"message": message,
} if {
	input.patterns == []
	_all_in_use
	some message in protection.all_messages("*", _rules, _kinds)
}
