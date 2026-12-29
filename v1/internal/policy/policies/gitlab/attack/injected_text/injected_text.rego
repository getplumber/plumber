# METADATA
# title: A stranger's text runs in a script
# description: |
#   The input gives each script line that a finding says runs a dangerous
#   variable, with the rules of its job and of the pipeline, and the CI/CD
#   variables of the settings. A path needs a job that runs in a merge
#   request pipeline and a secret that isn't protected. A member always has
#   to start the pipeline of a fork in the parent project, so it is never
#   worse than a D. A rule that only accepts the project's own branches
#   keeps strangers out.
package gitlab.attack.injected_text

import data.lib.attack

# METADATA
# title: Paths of a stranger's text
# entrypoint: true
# description: One path for each script line that runs a merge request's text next to a secret.
paths contains {
	"grade": attack.grade([_barrier]),
	"title": $"Anyone who opens a merge request can use {attack.listed([v.name | some v in secrets])}",
	"steps": array.concat(
		[_entry(job.name, starts), _link(job.link), _barrier],
		[_target(v.name) | some v in secrets],
	),
} if {
	_pipeline_starts
	secrets := [v | some v in input.variables; _reachable(v)]
	secrets != []
	some job in input.jobs
	_written(job.link.refs)
	starts := _starts(job)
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

_pipeline_starts if input.workflow == []

_pipeline_starts if _first(input.workflow)

_starts(job) := {"file": rule.file, "line": rule.line} if {
	rule := _first(job.rules)
} else := {"file": job.file, "line": job.line} if {
	job.rules == []
	"merge_requests" in job.only
}

_first(rules) := rules[i] if {
	i := min({n | some n, rule in rules; _matches(rule["if"])})
	rules[i].when != "never"
}

_matches("")

_matches(condition) if {
	regex.match(`\$CI_PIPELINE_SOURCE\s*==\s*["']merge_request_event["']|\$CI_MERGE_REQUEST_\w+`, condition)
	not regex.match(`\$CI_MERGE_REQUEST_\w+\s*==\s*null`, condition)
	not _own(condition)
}

_own(condition) if {
	some pattern in _own_branches
	regex.match(pattern, condition)
}

_own_branches := {
	`\$CI_MERGE_REQUEST_SOURCE_PROJECT_\w+\s*==\s*\$CI_(MERGE_REQUEST_)?PROJECT_`,
	`\$CI_(MERGE_REQUEST_)?PROJECT_\w+\s*==\s*\$CI_MERGE_REQUEST_SOURCE_PROJECT_`,
}

_reachable(v) if {
	not v.protected
	v.environment == "*"
	_secret(v)
}

_secret(v) if v.masked

_secret(v) if v.type == "file"

_secret(v) if regex.match(`(?i)token|secret|passw|credential|(^|_)key`, v.name)

_entry(name, at) := {
	"kind": "entry",
	"file": at.file,
	"line": at.line,
	"text": $"a merge request starts the job `{name}`",
}

_link(link) := {
	"kind": "link",
	"code": link.code,
	"file": link.file,
	"line": link.line,
	"text": "their text runs as code",
}

_barrier := {
	"kind": "barrier",
	"text": "a member has to start the pipeline of a fork in this project",
}

_target(name) := {
	"kind": "target",
	"text": $"the job holds `{name}`, set in the CI/CD settings",
}
