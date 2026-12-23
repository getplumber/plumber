# METADATA
# title: Required names
# description: |
#   Checks a requirement written as groups, the shape the required checks
#   share: the outer list is an OR, each group an AND of names.
package lib.required

# METADATA
# title: Missing names
# description: |
#   The names each group still misses among the present ones, as text for a
#   message, when no group is met: one group's names joined with and, the
#   groups with or. Undefined when a group is met or there is no group.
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
