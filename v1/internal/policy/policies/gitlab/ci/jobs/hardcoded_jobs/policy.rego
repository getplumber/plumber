# METADATA
# title: Jobs must come from an include
# description: |
#   A job must come from an included template, component or file, not from
#   the project's own CI files, where it escapes the review and versioning of
#   shared CI. A job that redefines or extends an included job comes from the
#   include.
package gitlab.ci.jobs.hardcoded_jobs

# METADATA
# title: Hardcoded job
# entrypoint: true
# description: A job is defined in the project's own CI files (GL-CI-JOBS-1).
deny contains {
	"code": "GL-CI-JOBS-1",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` is defined in the project CI configuration, not in an included template or component.",
} if {
	some job in input.jobs
	job.origin == "hardcoded"
}
