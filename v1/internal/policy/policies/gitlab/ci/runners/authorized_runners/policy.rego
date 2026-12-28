# METADATA
# title: Jobs run on authorized runners
# description: |
#   A job in scope, by default one that reads secrets, must ask for an
#   authorized runner: its tags satisfy an entry of authorized_runners, none
#   is a forbidden label, and no GitLab.com hosted runner can pick it up when
#   those are forbidden. A trigger job runs on no runner, and a job whose tags
#   can't be read in full is left out. Each combination of
#   a parallel:matrix that sets the tags is judged on its own.
package gitlab.ci.runners.authorized_runners

import data.lib.capabilities
import data.lib.runners

# METADATA
# title: Unauthorized runner
# entrypoint: true
# description: |
#   A job asks for a runner no authorized entry covers, a forbidden label or
#   a GitLab.com hosted runner (GL-CI-RUNNERS-1), or only the variables in its tags
#   decide (GL-CI-RUNNERS-2).
deny contains runners.finding(_codes, job, capability, verdict) if {
	some job in input.jobs
	not job.trigger
	job.tags_resolved
	verdicts := runners.verdicts(job.requests, input.config, _hosted)
	verdicts != []
	capability := capabilities.in_scope(job, input.scripts, input.config)
	some verdict in verdicts
}

_codes := {"unauthorized": "GL-CI-RUNNERS-1", "unknowable": "GL-CI-RUNNERS-2"}

_hosted := {
	"runner": "a GitLab.com hosted runner",
	"known": input.host == "gitlab.com",
	"labels": [runners.starting_with("saas-")],
}
