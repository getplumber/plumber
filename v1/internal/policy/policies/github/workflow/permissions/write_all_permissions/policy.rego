# METADATA
# title: Jobs must not get every permission
# description: |
#   No job of the repository's workflows may run with permissions set to
#   write-all, on the job or on its workflow. The input gives the block that
#   applies to each job. A job of an imported workflow isn't in the input,
#   since it runs with the token of the job that calls it.
package github.workflow.permissions.write_all_permissions

# METADATA
# title: Every permission granted
# entrypoint: true
# description: A job runs with write-all permissions (GH-WORKFLOW-PERMISSIONS-2).
deny contains {
	"code": "GH-WORKFLOW-PERMISSIONS-2",
	"file": job.file,
	"line": job.permissions.line,
	"job": job.name,
	"message": $"Job `{job.name}` runs with `permissions: write-all`, so its token can write to everything.",
} if {
	some job in input.jobs
	job.permissions.value == "write-all"
}
