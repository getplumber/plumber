# METADATA
# title: Action refs must not collide
# description: |
#   A step or a job must not name a ref that is both a tag and a branch of the
#   action's repository: GitHub takes the tag today, but the branch can take
#   its place. When the workflow lockfile locks such a step and the two name
#   different commits, the runner refuses the entry.
package github.workflow.uses.colliding_refs

import data.github.workflow.uses.lockfile
import data.github.workflow.uses.references

# METADATA
# title: Colliding ref
# entrypoint: true
# description: A step or a call names a ref that is both a tag and a branch (GH-WORKFLOW-USES-1).
deny contains {
	"code": "GH-WORKFLOW-USES-1",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"message": concat("", [
		$"{references.subject(ref)}, whose ref is both a tag and a branch of its repository",
		$"{_outcome(ref, revision)}.",
	]),
} if {
	some ref in input.references
	revision := input.revisions[ref.revision]
	revision.tag
	revision.branch
}

_outcome(ref, revision) := concat("", [
	": the runner refuses its entry in the workflow lockfile, so the job doesn't start. ",
	"Take the workflow out of the lockfile and pin the commit SHA",
]) if {
	ref.job != ""
	lockfile.locked(ref)
	revision.tag.commit != revision.branch.commit
} else := ""
