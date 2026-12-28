# METADATA
# title: The workflow lockfile must list every action
# description: |
#   A workflow that .github/workflows/actions.lock lists must have every
#   action it uses in its entry, the ones of the repository's own actions
#   included. The run doesn't start when one of its own is missing, and the
#   step fails when an own action holds it.
package github.workflow.uses.lockfile_missing_refs

import data.github.workflow.uses.lockfile
import data.github.workflow.uses.references

# METADATA
# title: Reference missing from the lockfile
# entrypoint: true
# description: A step isn't in the lockfile entry of its workflow (GH-WORKFLOW-USES-11).
deny contains {
	"code": "GH-WORKFLOW-USES-11",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"message": concat("", [
		$"{references.subject(ref)}, which the lockfile entry of {_names(missing)} doesn't list: ",
		$"{_consequence(missing)}.",
	]),
} if {
	some ref in input.references
	missing := lockfile.missing(ref)
	missing != set()
}

_named := 3

_names(callers) := $"{concat(", ", array.slice(names, 0, _named))}{_more(count(names) - _named)}" if {
	names := sort({$"`{caller.workflow}`" | some caller in callers})
}

_more(left) := $" and {left} more" if {
	left > 0
} else := ""

_consequence(callers) := "the run doesn't start. Run `gh actions-lock`" if {
	some caller in callers
	caller.via == []
} else := concat("", [
	$"the step fails. Write `$/{substring(inner, 2, -1)}` instead of `{inner}` in the action that calls it, ",
	$"then run `gh actions-lock{_migrate(callers)}`",
]) if {
	inner := min({used | some caller in callers; some i, used in caller.via; i > 0; startswith(used, "./")})
} else := $"the step fails. Run `gh actions-lock{_migrate(callers)}`"

_migrate(callers) := " --migrate-local-actions" if {
	some caller in callers
	startswith(caller.via[0], "./")
} else := ""
