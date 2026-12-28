# METADATA
# title: The pipeline must include the required components
# description: |
#   The pipeline must include every component of at least one group of
#   required_groups, and the project must not redefine, in its own files,
#   the keys of a job a required component brings.
package gitlab.ci.include.required_components

import data.gitlab.ci.include.required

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
	missing := required.missing(input.config.required_groups, input.includes)
}

deny contains {
	"code": "ISSUE-409",
	"file": r.job.file,
	"line": r.job.line,
	"job": r.job.name,
	"message": $"Job `{r.job.name}` redefines {r.keys} of the required component `{r.name}`.",
} if {
	some r in required.redefined(input.config.required_groups, input.includes, input.jobs)
}
