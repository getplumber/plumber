# jobs-authorized-runners (ISSUE-511, ISSUE-512): the jobs in scope of
# jobsMustRunOnAuthorizedRunners (by default the jobs with the secrets_access
# capability) must ask for an authorized runner: GitLab tags, GitHub runs-on
# labels and runner group.
#
# The judgement is made in Go (control/authorized_runners.go) and handed over
# as input.config.jobsMustRunOnAuthorizedRunners.verdicts, one per runner that
# does not pass (one per matrix combination when runs-on reads matrix
# values). The patterns use the capability glob dialect, where `$`, `{` and
# `}` are literal; Rego's glob.match reads `{a,b}` as an alternation, so
# `runs-on=${{ github.run_id }}` would not match itself here.
#
# ISSUE-511: the runner is not authorized (a forbidden label, a runner GitHub
# or GitLab.com operates, or no authorized entry it can satisfy).
# ISSUE-512: an expression decides whether it is authorized.
package jobs_authorized_runners

import rego.v1

deny contains finding if {
	some v in input.config.jobsMustRunOnAuthorizedRunners.verdicts
	v.status == "unauthorized"
	finding := {
		"code": "ISSUE-511",
		"severity": "high",
		"message": v.message,
		"job": v.job,
		"file": v.file,
		"line": v.line,
		"runner": v.runner,
	}
}

deny contains finding if {
	some v in input.config.jobsMustRunOnAuthorizedRunners.verdicts
	v.status == "unknowable"
	finding := {
		"code": "ISSUE-512",
		"severity": "high",
		"message": v.message,
		"job": v.job,
		"file": v.file,
		"line": v.line,
		"runner": v.runner,
	}
}
