# METADATA
# title: Protected branches
# description: |
#   The default branch and the branches matching name_patterns must be
#   protected, and the protection GitLab applies to each, the most
#   permissive mix of the rules that match it, must meet the settings.
package gitlab.project.protection.branches

import data.lib.protection

_config := input.config

_scoped := protection.scoped(input.branches, input.default_branch, input.config)

_matching[name] contains rule if {
	some name in _scoped
	some rule in input.rules
	glob.match(rule.pattern, ["/"], name)
}

_force_push contains name if {
	not _config.allow_force_push
	some name, rules in _matching
	some rule in rules
	rule.allow_force_push
}

_code_owners contains name if {
	some name, rules in _matching
	some rule in rules
	rule.code_owner_approval_required
}

_no_code_owners contains name if {
	_config.code_owner_approval_required
	some name, _ in _matching
	not name in _code_owners
}

_setting := {"merge_levels": "min_merge_access_level", "push_levels": "min_push_access_level"}

_too_low[kind][name] := [level, wanted] if {
	some kind, key in _setting
	some name, rules in _matching
	levels := {level | some rule in rules; some level in rule[kind]; level != 0}
	levels != set()
	level := min(levels)
	wanted := object.get(_config, key, 0)
	_violates(wanted, level)
}

_violates(0, _)

_violates(wanted, level) if {
	wanted > 0
	wanted > level
}

_reasons[name] := array.flatten([
	["force push is allowed" | name in _force_push],
	["code owner approval is not required" | name in _no_code_owners],
	[sprintf("merge access level %d is more permissive than the configured %d", pair) |
		pair := _too_low.merge_levels[name]
	],
	[sprintf("push access level %d is more permissive than the configured %d", pair) |
		pair := _too_low.push_levels[name]
	],
]) if {
	some name, _ in _matching
}

# METADATA
# title: Unprotected branch
# entrypoint: true
# description: A branch that must be protected has no protection rule (GL-PROJECT-PROTECTION-1).
deny contains {
	"code": "GL-PROJECT-PROTECTION-1",
	"file": "",
	"line": 0,
	"message": protection.unprotected_message(name),
} if {
	some name in _scoped
	not _matching[name]
}

# METADATA
# title: Non-compliant branch protection
# description: The protection of a branch misses a setting (GL-PROJECT-PROTECTION-2).
deny contains {
	"code": "GL-PROJECT-PROTECTION-2",
	"file": "",
	"line": 0,
	"message": protection.non_compliant_message(name, reasons),
} if {
	some name, reasons in _reasons
	reasons != []
}
