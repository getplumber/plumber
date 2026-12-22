# METADATA
# title: Protected tags
# description: |
#   Tags in use must be protected: updates and deletions blocked, and
#   creation restricted to Maintainers when require_creation_restricted is
#   set. With no patterns, one rule on all tags must do it; otherwise each
#   pattern that an existing tag matches must be covered. Every GitLab
#   protected tag blocks updates and deletions, so they make one kind.
package gitlab.protection.tags

default _required := ["change"]

_required := ["change", "creation"] if input.config.require_creation_restricted

_clauses := {
	"change": "tag updates are not blocked and tag deletions are not blocked",
	"creation": "tag creation is not restricted",
}

_protects.change contains rule.pattern if some rule in input.rules

_protects.creation contains rule.pattern if {
	some rule in input.rules
	not _open(rule.create_levels)
}

_open(levels) if {
	some level in levels
	level > 0
	level < 40
}

_matching_tags[pattern] contains tag if {
	some pattern in input.patterns
	some tag in input.tags
	glob.match(pattern, ["/"], tag)
}

_covers[pattern] contains rule.pattern if {
	some pattern in input.patterns
	some rule in input.rules
	rule.pattern == pattern
}

_covers[pattern] contains rule.pattern if {
	some pattern in input.patterns
	some rule in input.rules
	glob.match(rule.pattern, ["/"], pattern)
}

_tag_rules[tag] contains rule.pattern if {
	some tags in _matching_tags
	some tag in tags
	some rule in input.rules
	glob.match(rule.pattern, ["/"], tag)
}

_uncovered[kind] contains pattern if {
	some kind, protecting in _protects
	some pattern, tags in _matching_tags
	some tag in tags
	object.get(_tag_rules, tag, set()) & protecting == set()
}

_has[kind] contains pattern if {
	some kind, protecting in _protects
	some pattern, covers in _covers
	covers & protecting != set()
	not pattern in object.get(_uncovered, kind, set())
}

_missing[pattern] := [kind | some kind in _required; not pattern in object.get(_has, kind, set())] if {
	some pattern, _ in _matching_tags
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

_all_has contains kind if {
	some kind, protecting in _protects
	"**" in protecting
}

_all_missing := [kind | some kind in _required; not kind in _all_has]

_message(none, _, missing, required, _) := none if count(missing) == required

_message(_, partial, missing, required, clauses) := concat("", [
	partial,
	concat(" and ", [clauses[kind] | some kind in missing]),
	".",
]) if {
	count(missing) != required
}

# METADATA
# title: Unprotected tag pattern
# entrypoint: true
# description: A tag pattern in use isn't fully protected (ISSUE-510).
deny contains {
	"code": "ISSUE-510",
	"file": "",
	"line": 0,
	"message": _message(
		$"Tag pattern `{pattern}` is not protected.",
		$"Tag pattern `{pattern}` is not fully protected, ",
		missing, count(_required), _clauses,
	),
} if {
	some pattern, missing in _missing
	missing != []
}

# METADATA
# title: Tags not protected on all tags
# description: With no patterns, no rule on all tags protects them (ISSUE-510).
deny contains {
	"code": "ISSUE-510",
	"file": "",
	"line": 0,
	"message": _message(
		"Tags are not protected by a rule on all tags (`*`).",
		"Tags are not fully protected by rules on all tags (`*`), ",
		_all_missing, count(_required), _clauses,
	),
} if {
	input.patterns == []
	_all_in_use
	_all_missing != []
}
