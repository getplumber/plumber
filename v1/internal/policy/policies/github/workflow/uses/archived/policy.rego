# METADATA
# title: Actions must not come from an archived repository
# description: |
#   An archived repository gets no security fix, so nothing a workflow runs
#   must come from one. A repository GitHub gave no answer for is left out.
package github.workflow.uses.archived

import data.github.workflow.uses.references

# METADATA
# title: Archived action
# entrypoint: true
# description: A step or a call uses an archived repository (GH-WORKFLOW-USES-4).
deny contains {
	"code": "GH-WORKFLOW-USES-4",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"message": $"{references.subject(ref)}, whose repository is archived: it gets no more security fixes.",
} if {
	some ref in input.references
	input.repositories[ref.repository].isArchived
}
