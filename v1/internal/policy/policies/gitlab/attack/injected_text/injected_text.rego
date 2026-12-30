# METADATA
# title: A stranger's text runs in a script
# description: |
#   The input gives each script line that a finding says runs a dangerous
#   variable, with the rules of its job and of the pipeline, and the CI/CD
#   variables of the settings. A path needs a job that runs in a merge
#   request pipeline and a secret that isn't protected. A member always has
#   to start the pipeline of a fork in the parent project, so it is never
#   worse than a D.
package gitlab.attack.injected_text

import data.lib.attack
import data.lib.attack.gitlab

# METADATA
# title: Paths of a stranger's text
# entrypoint: true
# description: One path for each script line that runs a merge request's text next to a secret.
paths contains {
	"grade": attack.grade([gitlab.barrier]),
	"title": $"Anyone who opens a merge request can use {attack.listed(secrets)}",
	"steps": array.concat(
		[gitlab.entry(job.name, starts), attack.link(job.link, "their text runs as code"), gitlab.barrier],
		[gitlab.goal(name) | some name in secrets],
	),
} if {
	gitlab.pipeline_starts(input.workflow)
	some job in input.jobs
	secrets := sort({v.name | some v in input.variables; gitlab.reachable(v, job.environment)})
	secrets != []
	_written(job.link.refs)
	starts := gitlab.starts(job, input.workflow)
}

_written(refs) if {
	some ref in refs
	some pattern in _written_by_strangers
	regex.match(pattern, ref)
}

_written_by_strangers := {
	`^CI_MERGE_REQUEST_(TITLE|DESCRIPTION|SOURCE_BRANCH_NAME)$`,
	`^CI_COMMIT_(MESSAGE|TITLE|DESCRIPTION|AUTHOR|REF_NAME)$`,
}
