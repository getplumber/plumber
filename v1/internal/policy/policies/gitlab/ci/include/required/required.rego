# METADATA
# title: Required includes
# description: |
#   What the checks on required includes share: the names the includes miss,
#   and the jobs of a required include that the project redefines.
package gitlab.ci.include.required

import data.lib.required as names

# METADATA
# title: Missing names
# description: |
#   The names each group still misses among the names of the includes, as
#   text for a message. Undefined when a group is met or there is no group.
missing(groups, includes) := names.missing(groups, {n | some inc in includes; some n in inc.names})

# METADATA
# title: Redefined jobs
# description: |
#   Each job of an include that a group names, which the project redefines:
#   the name, the job, and its redefined keys as text for a message. A job
#   that only extends a job of the include doesn't redefine it.
redefined(groups, includes, jobs) := {{"name": name, "job": job, "keys": keys} |
	some name in names.listed(groups)
	some inc in includes
	name in inc.names
	some job in jobs
	job.include == inc.location
	job.in_include
	job.overrides != []
	keys := concat(", ", [$"`{k}`" | some k in job.overrides])
}
