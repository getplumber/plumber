# METADATA
# title: Jobs must declare the permissions of their token
# description: |
#   Each job of the repository's workflows must have a permissions block, its
#   own or its workflow's. The input gives the one that applies, and an empty
#   block has a null value. A job of an imported workflow isn't in the input,
#   since it runs with the token of the job that calls it.
package github.workflow.permissions.missing_permissions

# METADATA
# title: Missing permissions
# entrypoint: true
# description: A job runs with the repository's default permissions (GH-WORKFLOW-PERMISSIONS-1).
deny contains {
	"code": "GH-WORKFLOW-PERMISSIONS-1",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` has no `permissions:` block, so its token gets the repository's default permissions.",
} if {
	some job in input.jobs
	object.get(job, ["permissions", "value"], null) == null
}
