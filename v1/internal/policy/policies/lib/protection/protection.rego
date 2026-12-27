# METADATA
# title: Protection
# description: What both forges decide about the protection of branches and tags.
package lib.protection

# METADATA
# title: Branches in scope
# description: The branches that must be protected, the default one and those a pattern names.
scoped(names, default_branch, config) := {name |
	some name in names
	_in_scope(name, default_branch, config)
}

_in_scope(name, name, config) if config.default_must_be_protected

_in_scope(name, _, config) if {
	some pattern in object.get(config, "name_patterns", [])
	glob.match(pattern, null, name)
}

_joined(list) := list[0] if count(list) == 1

_joined(list) := $"{concat(", ", array.slice(list, 0, count(list) - 1))}, and {list[count(list) - 1]}" if {
	count(list) > 1
}

# METADATA
# title: Message about an unprotected branch
# description: No rule protects the branch.
unprotected_message(name) := $"Branch `{name}` is not protected."

# METADATA
# title: Message about a non-compliant branch
# description: The settings that the protection of the branch misses.
non_compliant_message(name, reasons) := concat("", [
	$"Branch `{name}` has non-compliant protection settings: ",
	_joined(reasons), ".",
])

# METADATA
# title: Tags of each pattern
# description: The existing tags that each pattern in use matches.
in_use(patterns, tags) := {pattern: matching |
	some pattern in patterns
	matching := {tag | some tag in tags; glob.match(pattern, ["/"], tag)}
	matching != set()
}

# METADATA
# title: Protections a repository asks for
# scope: document
# description: Tag creation counts only when the setting asks for it.
required(true) := ["update", "deletion", "creation"]

required(false) := ["update", "deletion"]

# METADATA
# title: Protections each pattern lacks
# description: |
#   A pattern has a protection when a rule that has it covers the pattern
#   itself, and one covers each of its tags. A rule has the patterns
#   as they are written, the globs to include and exclude, and what it
#   protects from.
missing(tags_of, rules, kinds) := {pattern: lacking |
	having := {kind: {i | some i, rule in rules; kind in rule.protects} | some kind in kinds}
	covering := {tag: {i | some i, rule in rules; _matches(rule, tag)} | some tags in tags_of; some tag in tags}
	some pattern, tags in tags_of
	own := {i | some i, rule in rules; _covers(rule, pattern)}
	lacking := [kind | some kind in kinds; not _protected(own, [covering[tag] | some tag in tags], having[kind])]
	lacking != []
}

_protected(own, of_tags, having) if {
	own & having != set()
	every covering in of_tags {
		covering & having != set()
	}
}

_covers(rule, pattern) if {
	pattern in rule.names
	not _any(rule.exclude, pattern)
}

_covers(rule, pattern) if _matches(rule, pattern)

_matches(rule, name) if {
	not _any(rule.exclude, name)
	_any(rule.include, name)
}

_any(patterns, name) if {
	some glob_pattern in patterns
	glob.match(glob_pattern, ["/"], name)
}

_on_all(rules, kind) if {
	some rule in rules
	"**" in rule.include
	rule.exclude == []
	kind in rule.protects
}

_clauses := {
	"update": "tag updates are not blocked",
	"deletion": "tag deletions are not blocked",
	"creation": "tag creation is not restricted",
}

_clause(lacking) := concat(" and ", [_clauses[kind] | some kind in lacking])

# METADATA
# title: Messages about the patterns
# description: One message for each pattern that lacks a protection.
pattern_messages(tags_of, rules, kinds) := {message |
	some pattern, lacking in missing(tags_of, rules, kinds)
	message := _pattern_message(pattern, lacking, kinds)
}

_pattern_message(pattern, lacking, kinds) := $"Tag pattern `{pattern}` is not protected." if {
	lacking == kinds
} else := $"Tag pattern `{pattern}` is not fully protected, {_clause(lacking)}."

# METADATA
# title: Messages about all the tags
# description: |
#   What the rules on all tags lack, with the name the forge gives to all
#   tags. Only a rule on every tag, with no exclusion, counts.
all_messages(name, rules, kinds) := {message |
	lacking := [kind | some kind in kinds; not _on_all(rules, kind)]
	lacking != []
	message := _all_message(name, lacking, kinds)
}

_all_message(name, lacking, kinds) := $"Tags are not protected by a rule on all tags (`{name}`)." if {
	lacking == kinds
} else := $"Tags are not fully protected by rules on all tags (`{name}`), {_clause(lacking)}."
