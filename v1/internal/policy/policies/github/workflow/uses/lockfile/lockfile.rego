# METADATA
# title: Workflow lockfile
# description: |
#   What .github/workflows/actions.lock says of a step. The runner applies the
#   lockfile to the workflows it lists. The input gives the workflows that
#   reach the file of a step, with the uses that lead to it, and the anchor:
#   the first action of another repository among them. That action runs its own
#   steps at their locked commits only when it is locked itself.
package github.workflow.uses.lockfile

# METADATA
# title: Locked step
# scope: document
# description: Every workflow that reaches the step locks it.
locked(ref) if {
	not ref.workflow
	_callers(ref.file) != []
	input.lockfile.dependencies[ref.revision]
	not _unlocked_anchor(ref.file)
	_listed(ref.file, ref.revision)
}

# METADATA
# title: Workflows that miss a step
# scope: document
# description: |
#   The callers whose entry in the lockfile doesn't list the step, though the
#   runner requires it. An empty entry gives the job no lockfile when it runs,
#   so only the steps the workflow itself holds are checked there.
missing(ref) := _missing(ref.file, ref.revision) if {
	not ref.workflow
	not ref.local
} else := set()

_missing(file, revision) := {caller |
	some caller in _callers(file)
	caller.anchor == ""
	entry := input.lockfile.workflows[caller.workflow]
	not entry[revision]
	_checked(entry, caller.via)
}

_callers(file) := object.get(input.callers, file, [])

_unlocked_anchor(file) if {
	some caller in _callers(file)
	caller.anchor != ""
	not _entry(caller.anchor, caller.workflow)
}

_entry(revision, workflow) if {
	input.lockfile.dependencies[revision]
	input.lockfile.workflows[workflow][revision]
}

_listed(file, revision) if revision in intersection(_entries(file))

_listed(file, _) if _entries(file) == set()

_entries(file) := {object.keys(object.get(input.lockfile.workflows, caller.workflow, {})) |
	some caller in _callers(file)
	caller.anchor == ""
}

_checked(_, []) := true

_checked(entry, _) if entry != {}
