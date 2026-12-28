# METADATA
# title: Jobs run on authorized runners
# description: |
#   A job in scope, by default one that reads secrets, must ask for an
#   authorized runner: the labels and the group of its runs-on satisfy an entry
#   of authorized_runners, none is a forbidden label, and no GitHub-hosted
#   runner can pick it up when those are forbidden. A runner group is never
#   counted as GitHub-hosted. A job that calls a reusable workflow has no
#   request: the jobs of that workflow are judged. Each combination of a matrix
#   that sets the labels or the group is judged on its own. Reading
#   secrets.GITHUB_TOKEN gives no capability, since every job has it.
package github.workflow.runners.authorized_runners

import data.lib.capabilities
import data.lib.runners

# METADATA
# title: Unauthorized runner
# entrypoint: true
# description: |
#   A job asks for a runner no authorized entry covers, a forbidden label or
#   a GitHub-hosted runner (GH-WORKFLOW-RUNNERS-1), or only the expressions in its runs-on
#   decide (GH-WORKFLOW-RUNNERS-2).
deny contains runners.finding(_codes, job, capability, verdict) if {
	some job in input.jobs
	verdicts := runners.verdicts(job.requests, input.config, _hosted)
	verdicts != []
	capability := capabilities.in_scope(_without_token(job), {}, input.config)
	some verdict in verdicts
}

_codes := {"unauthorized": "GH-WORKFLOW-RUNNERS-1", "unknowable": "GH-WORKFLOW-RUNNERS-2"}

_hosted := {
	"runner": "a GitHub-hosted runner",
	"known": true,
	"labels": [runners.starting_with(prefix) | some prefix in ["ubuntu-", "windows-", "macos-"]],
}

_without_token(job) := object.union(job, {"github_expressions": [expression |
	some expression in job.github_expressions
	expression != "secrets.github_token"
]})
