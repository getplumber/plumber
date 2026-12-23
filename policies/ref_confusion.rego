# ref-confusion (ISSUE-402) — flag external CI references whose symbolic
# name exists upstream as BOTH a tag and a branch. Covers two surfaces:
#   - GitHub Actions `uses:` refs (jobs[].uses[].metadata.refIsAmbiguous)
#   - GitLab `include:` project `ref:` / component `@version` refs
#     (includes[].refIsAmbiguous)
# The platform resolves tags first, so the reference works today; but the
# ambiguity is a supply-chain landmine: a maintainer who later ships a
# breaking change on the branch, a typo that drops the expected ref prefix,
# or a tag deletion, each silently swaps which of the two revisions runs.
#
# Both surfaces are API-backed: the collector does the cross-existence
# probe and sets RefIsAmbiguous=true only on a confirmed tag+branch
# double-hit. Degraded mode (no API auth / failed probe) leaves the field
# zero-valued and the rule stays silent to avoid false positives.
package ref_confusion

import rego.v1
import data.lib.provenance

# GitHub: a `uses:` action ref that resolves as both a tag and a branch.
deny contains finding if {
	some i, j
	job := input.pipeline.jobs[i]
	action := job.uses[j]
	action.metadata.refIsAmbiguous == true
	base := {
		"code":     "ISSUE-402",
		"severity": "medium",
		"message":  provenance.message(sprintf("Job `%s` references `%s`, whose ref resolves as both a tag and a branch upstream.", [job.name, action.uses]), action),
		"job":      job.name,
		"uses":     action.uses,
		"line":     object.get(action, "line", 0),
	}
	finding := object.union(object.union(base, _locked_fields(job, action)), provenance.fields(action))
}

# _locked_fields: the runner refuses a step's own locked entry whose tag
# and branch name different commits, and the job does not start (#700).
default _locked_fields(_, _) := {}

_locked_fields(job, action) := {
	"occurrenceSeverity": "low",
	"message":            provenance.message(sprintf("Job `%s` references `%s`, whose ref resolves as both a tag and a branch upstream: the runner refuses its entry in the workflow lockfile, so the job does not start. Keep the workflow out of the lockfile and pin the commit SHA, which gh actions-lock rewrites back to the tag.", [job.name, action.uses]), action),
} if {
	action.lockedByLockfile
	count(object.get(action, "via", [])) == 0
	action.metadata.refBranchDiffers
}

# GitLab: an `include:` (project ref: or component @version) whose ref
# resolves as both a tag and a branch in the source project.
deny contains finding if {
	some i
	inc := input.pipeline.includes[i]
	inc.refIsAmbiguous == true
	finding := {
		"code":                  "ISSUE-402",
		"severity":              "medium",
		"message":               sprintf("The include `%s` pins the ref `%s`, which resolves as both a tag and a branch in the source project.", [inc.source, inc.ref]),
		# No "job": an include is not a job. includePath names what this finding
		# is about (finding/identity). componentName stays as payload.
		"includePath":           inc.source,
		"file":                  object.get(inc, "originFile", ""),
		"line":                  object.get(inc, "originLine", 0),
		"version":               inc.ref,
		"subject":               _include_subject(inc),
		"gitlabIncludeLocation": inc.source,
		"gitlabIncludeType":     inc.kind,
		"nested":                object.get(inc, "nested", false),
		"componentName":         object.get(inc, "componentName", ""),
		"originHash":            object.get(inc, "originHash", 0),
	}
}

# _include_subject: the include at its ref, the entry an attack path
# starts from; the bare source when the include names no ref.
_include_subject(inc) := sprintf("%s@%s", [inc.source, inc.ref]) if {
	object.get(inc, "ref", "") != ""
} else := inc.source
