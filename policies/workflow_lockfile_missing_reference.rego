# workflow-lockfile-missing-reference - flag a remote action that a
# workflow listed in the workflow lockfile (.github/workflows/actions.lock)
# uses but its entry under `workflows:` does not list (#707). The runner
# requires every one of them: a `uses:` written in the workflow stops the
# whole run at startup ("Invalid lockfile: The lockfile is missing ..."),
# one inside a `./` or `$/` composite of the repository fails that step
# when it runs ("lockfile missing pin for ..."). gh actions-lock cannot
# list what a `./` composite uses; --migrate-local-actions rewrites it to
# `$/`, which it can (getplumber-examples/github-actions-miscellaneous-knowledge,
# test/2026-12-18-lockfile-local-actions, runs 50313074114, 50313071566
# and 50313443673). The collector marks these steps lockfileUnlisted.
package workflow_lockfile_missing_reference

import rego.v1
import data.lib.provenance

deny contains finding if {
	some job in input.pipeline.jobs
	some use in job.uses
	use.lockfileUnlisted
	finding := object.union({
		"code":     "ISSUE-718",
		"severity": "medium",
		"message":  provenance.message(sprintf("job %q uses %q, which its workflow's lockfile entry does not list: %s", [job.name, use.uses, _consequence(use)]), use),
		"job":      job.name,
		"uses":     use.uses,
		"line":     object.get(use, "line", 0),
	}, provenance.fields(use))
}

_consequence(use) := "the run does not start — run gh actions-lock" if {
	count(object.get(use, "via", [])) == 0
} else := "the composite step fails — run gh actions-lock --migrate-local-actions" if {
	startswith(use.via[0], "./")
} else := "the composite step fails — run gh actions-lock"
