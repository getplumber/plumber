# METADATA
# title: Workflow files must be valid
# description: |
#   Each file of .github/workflows must parse as a workflow. GitHub doesn't run
#   one that doesn't.
package github.workflow.syntax.invalid_workflows

# METADATA
# title: Invalid workflow
# entrypoint: true
# description: A workflow file doesn't parse (GH-WORKFLOW-SYNTAX-1).
deny contains {
	"code": "GH-WORKFLOW-SYNTAX-1",
	"file": workflow.file,
	"line": 0,
	"message": $"The file isn't a valid workflow, so GitHub doesn't run it: {workflow.error}.",
} if {
	some workflow in input.workflows
}
