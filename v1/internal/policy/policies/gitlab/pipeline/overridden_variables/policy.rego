# METADATA
# title: The project's CI files must not set a controlled variable
# description: |
#   A controlled variable, such as SAST_DISABLED, belongs in the CI/CD settings.
#   A job or the root `variables:` keyword must not set it in one of the
#   project's own CI files. A value that an included template or component
#   ships is left out.
package gitlab.pipeline.overridden_variables

# METADATA
# title: Controlled variable overridden
# entrypoint: true
# description: The project's CI files set a variable the configuration controls (ISSUE-205).
deny contains {
	"code": "ISSUE-205",
	"file": v.file,
	"line": v.line,
	"job": job.name,
	"message": sprintf("Job `%s` overrides the controlled variable `%s` with %q.", [job.name, name, v.value]),
} if {
	some job in input.ci.jobs
	some name, v in object.get(job, "variables", {})
	_controlled(name, v.file)
}

deny contains {
	"code": "ISSUE-205",
	"file": v.file,
	"line": v.line,
	"message": sprintf("%s overrides the controlled variable `%s` with %q.", [_root, name, v.value]),
} if {
	some name, v in object.get(input.ci, "variables", {})
	_controlled(name, v.file)
}

_root := "The root `variables:` keyword of the CI configuration"

_controlled(name, file) if {
	name in object.get(input.config, "variables", [])
	file in object.get(input.ci, "project_files", [])
}
