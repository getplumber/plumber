# METADATA
# title: The pipeline must include the required templates
# description: |
#   The pipeline must include every template of at least one group of
#   required_groups, and the project must not redefine, in its own files,
#   the keys of a job a required template brings.
package gitlab.ci.include.required_templates

import data.gitlab.ci.include.required

# METADATA
# title: Required template missing
# entrypoint: true
# description: The pipeline includes none of the groups of required templates (GL-CI-INCLUDE-4).
deny contains {
	"code": "GL-CI-INCLUDE-4",
	"file": input.file,
	"line": 0,
	"message": $"The pipeline includes none of the required templates: it misses {missing}.",
} if {
	missing := required.missing(input.config.required_groups, input.includes)
}

deny contains {
	"code": "GL-CI-INCLUDE-5",
	"file": r.job.file,
	"line": r.job.line,
	"job": r.job.name,
	"message": $"Job `{r.job.name}` redefines {r.keys} of the required template `{r.name}`.",
} if {
	some r in required.redefined(input.config.required_groups, input.includes, input.jobs)
}
