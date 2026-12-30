# METADATA
# title: Actions must be pinned to a commit
# description: |
#   A step or a job must name the action or the reusable workflow of another
#   repository by its full commit SHA, since a tag or a branch can move.
#   Left out: the owners and repositories of trusted_owners, a tag that an immutable release
#   holds, and a step that the workflow lockfile locks.
package github.workflow.uses.pinned_by_sha

import data.github.workflow.uses.lockfile
import data.github.workflow.uses.references

# METADATA
# title: Mutable reference
# entrypoint: true
# description: A step or a call names a tag or a branch (GH-WORKFLOW-USES-3).
deny contains {
	"code": "GH-WORKFLOW-USES-3",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"refs": [ref.uses],
	"message": $"{references.subject(ref)} with a mutable ref{_gap(ref.workflow, ref.file)}. Pin it to a commit SHA.",
} if {
	some ref in input.references
	references.external(ref, input.repository)
	not ref.commit_sha
	not _trusted(ref.name)
	not _immutable(ref.revision)
	not lockfile.locked(ref)
}

_trusted(name) if {
	some owner in input.config.trusted_owners
	startswith($"{name}/", $"{owner}/")
}

_immutable(name) if {
	revision := input.revisions[name]
	revision.tag
	not revision.branch
	revision.release.immutable
}

default _gap(_, _) := ""

_gap(true, _) := ", which workflow lockfiles don't cover" if input.lockfile

_gap(false, file) := ", which the workflow lockfile doesn't list" if {
	input.lockfile
	some caller in input.callers[file]
	caller.own
}
