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
	"file": input.ci.path,
	"line": 0,
	"message": $"The pipeline includes none of the required templates: it misses {missing}.",
} if {
	missing := required.missing(object.get(input.config, "required_groups", []), required.names(_includes))
}

deny contains {
	"code": "ISSUE-406",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` redefines {keys} of the required template `{name}`.",
} if {
	some name in required.listed(object.get(input.config, "required_groups", []))
	some inc in _includes
	name in required.names([inc])
	some job in input.ci.jobs
	job.include == inc.location
	object.get(job, "overrides", []) != []
	keys := concat(", ", [$"`{k}`" | some k in job.overrides])
}

_includes contains inc if {
	some inc in input.ci.includes
	inc.kind != "component"
}
