# METADATA
# title: Required includes
# description: |
#   Checks a requirement written as groups, the shape the required checks
#   share: the outer list is an OR, each group an AND of names.
package gitlab.pipeline.required

# METADATA
# title: Missing names
# description: |
#   The names each group still misses among the names of the includes, as
#   text for a message, when no group is met: one group's names joined with
#   and, the groups with or. Undefined when a group is met or there is no
#   group.
missing(groups, includes) := concat(", or ", [_missing(group, present) | some group in groups]) if {
	groups != []
	present := {n | some inc in includes; some n in inc.names}
	not _met(groups, present)
}

# METADATA
# title: Redefined jobs
# description: |
#   Each job of an include that a group names, which the project redefines:
#   the name, the job, and its redefined keys as text for a message. A job
#   that only extends a job of the include doesn't redefine it.
redefined(groups, includes, jobs) := {{"name": name, "job": job, "keys": keys} |
	some name in listed(groups)
	some inc in includes
	name in inc.names
	some job in jobs
	job.include == inc.location
	job.in_include
	job.overrides != []
	keys := concat(", ", [$"`{k}`" | some k in job.overrides])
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
