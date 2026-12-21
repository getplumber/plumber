# METADATA
# title: The pipeline must include the required components
# description: |
#   The pipeline must include every component of at least one group of
#   required_groups, and the project must not redefine, in its own files,
#   the keys of a job a required component brings.
package gitlab.pipeline.required_components

import data.lib.required

# METADATA
# title: Required component missing
# entrypoint: true
# description: The pipeline includes none of the groups of required components (ISSUE-408).
deny contains {
	"code": "ISSUE-408",
	"file": input.file,
	"line": 0,
	"message": $"The pipeline includes none of the required components: it misses {missing}.",
} if {
	missing := required.missing(input.config.required_groups, {n | some inc in input.includes; some n in inc.names})
}

deny contains {
	"code": "ISSUE-409",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` redefines {keys} of the required component `{name}`.",
} if {
	some name in required.listed(input.config.required_groups)
	some inc in input.includes
	name in inc.names
	some job in input.jobs
	job.include == inc.location
	job.overrides != []
	keys := concat(", ", [$"`{k}`" | some k in job.overrides])
}
