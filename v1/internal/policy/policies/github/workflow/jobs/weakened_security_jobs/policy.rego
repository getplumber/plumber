# METADATA
# title: Security jobs must not be weakened
# description: |
#   A security job must fail the run when its scan fails, so it must not have
#   `continue-on-error: true`. A job is a security job when security_job_patterns
#   matches one of its names: its id, or its workflow's file name and its id, as
#   in codeql/analyze.
package github.workflow.jobs.weakened_security_jobs

# METADATA
# title: Weakened security job
# entrypoint: true
# description: A security job has continue-on-error (GH-WORKFLOW-JOBS-1).
deny contains {
	"code": "GH-WORKFLOW-JOBS-1",
	"file": job.file,
	"line": job.line,
	"job": job.id,
	"message": $"Security job `{job.id}` is weakened by `continue-on-error: true`, which hides a failed scan.",
} if {
	input.config.allow_failure_must_be_false
	some job in input.jobs
	lower(job.continue_on_error) == "true"
	some pattern in input.config.security_job_patterns
	some name in [job.id, $"{job.workflow}/{job.id}"]
	glob.match(pattern, null, name)
}
