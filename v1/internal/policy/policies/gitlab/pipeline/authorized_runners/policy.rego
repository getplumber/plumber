# METADATA
# title: Jobs run on authorized runners
# description: |
#   A job in scope, by default one that reads secrets, must ask for an
#   authorized runner. The analyzer judges each job's tags against the rule
#   and gives its verdicts; a verdict is a finding.
package gitlab.pipeline.authorized_runners

# METADATA
# title: Unauthorized runner
# entrypoint: true
# description: |
#   A job asks for a runner no authorized entry covers, a forbidden label or
#   a GitLab.com hosted runner (ISSUE-511), or for one only its variables
#   decide (ISSUE-512).
deny contains {
	"code": _codes[v.status],
	"file": v.file,
	"line": v.line,
	"job": v.job,
	"message": v.message,
} if {
	some v in input.config.verdicts
}

_codes := {"unauthorized": "ISSUE-511", "unknowable": "ISSUE-512"}
