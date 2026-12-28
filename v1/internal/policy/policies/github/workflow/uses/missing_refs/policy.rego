# METADATA
# title: A pinned commit must exist
# description: |
#   A commit SHA that an action is pinned to must exist in its repository. The
#   SHA of an annotated tag is accepted, since the runner follows it to its
#   commit. A repository GitHub gave no answer for is left out. A commit that
#   only a fork has isn't seen: GitHub finds it from the parent repository too.
package github.workflow.uses.missing_refs

import data.github.workflow.uses.references

# METADATA
# title: Missing commit
# entrypoint: true
# description: A step or a call pins a commit its repository doesn't have (GH-WORKFLOW-USES-6).
deny contains {
	"code": "GH-WORKFLOW-USES-6",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"message": $"{references.subject(ref)}, but its repository has no such commit.",
} if {
	some ref in input.references
	ref.commit_sha
	revision := input.revisions[ref.revision]
	not revision.tag
	not revision.branch
	not object.get(revision, ["object", "__typename"], "") in {"Commit", "Tag"}
}
