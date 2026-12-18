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
	"file": input.ci.path,
	"line": 0,
	"message": $"The pipeline includes none of the required components: it misses {missing}.",
} if {
	missing := required.missing(object.get(input.config, "required_groups", []), required.names(_includes))
}

deny contains {
	"code": "ISSUE-409",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` redefines {keys} of the required component `{name}`.",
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
	inc.kind == "component"
}
