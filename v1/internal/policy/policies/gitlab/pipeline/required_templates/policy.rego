# METADATA
# title: The pipeline must include the required templates
# description: |
#   The pipeline must include every template of at least one group of
#   required_groups, and the project must not redefine, in its own files,
#   the keys of a job a required template brings.
package gitlab.pipeline.required_templates

import data.lib.required

# METADATA
# title: Required template missing
# entrypoint: true
# description: The pipeline includes none of the groups of required templates (ISSUE-405).
deny contains {
	"code": "ISSUE-405",
	"file": input.file,
	"line": 0,
	"message": $"The pipeline includes none of the required templates: it misses {missing}.",
} if {
	missing := required.missing(input.config.required_groups, {n | some inc in input.includes; some n in inc.names})
}

deny contains {
	"code": "ISSUE-406",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` redefines {keys} of the required template `{name}`.",
} if {
	some name in required.listed(input.config.required_groups)
	some inc in input.includes
	name in inc.names
	some job in input.jobs
	job.include == inc.location
	job.overrides != []
	keys := concat(", ", [$"`{k}`" | some k in job.overrides])
}
