# METADATA
# title: Required includes
# description: |
#   Checks a requirement written as groups, the shape the required checks
#   share: the outer list is an OR, each group an AND of names.
package lib.required

# METADATA
# title: Names of includes
# description: Every name an include answers to, its path, alternate path, location or template path.
names(includes) := {n |
	some inc in includes
	some key in ["path", "alt_path", "location", "template_path"]
	n := object.get(inc, key, "")
	n != ""
}

# METADATA
# title: Missing names
# description: |
#   The names each group still misses, as text for a message, when no group
#   is met: one group's names joined with and, the groups with or. Undefined
#   when a group is met or there is no group.
missing(groups, present) := concat(", or ", [_missing(group, present) | some group in groups]) if {
	groups != []
	not _met(groups, present)
}

# METADATA
# title: Listed names
# description: Every name of every group.
listed(groups) := {name | some group in groups; some name in group}

_met(groups, present) if {
	some group in groups
	group != []
	every name in group {
		name in present
	}
}

_missing(group, present) := concat(" and ", [$"`{name}`" | some name in group; not name in present])
