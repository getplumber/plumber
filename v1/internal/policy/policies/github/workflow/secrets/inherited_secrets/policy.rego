# METADATA
# title: A call must name the secrets it passes
# description: |
#   A job that calls a reusable workflow must not pass it every secret with
#   `secrets: inherit`. The input gives each call that has a secrets key, in
#   the repository's workflows and in the ones they import.
package github.workflow.secrets.inherited_secrets

# METADATA
# title: Inherited secrets
# entrypoint: true
# description: A call passes every secret to a reusable workflow (GH-WORKFLOW-SECRETS-1).
deny contains {
	"code": "GH-WORKFLOW-SECRETS-1",
	"file": call.file,
	"line": call.line,
	"job": call.job,
	"message": concat("", [
		$"Job `{call.job}` passes every secret it can read to `{call.uses}` with `secrets: inherit`. ",
		"Name the ones that workflow needs.",
	]),
} if {
	some call in input.calls
	call.secrets == "inherit"
}
