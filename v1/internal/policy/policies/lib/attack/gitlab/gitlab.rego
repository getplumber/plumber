# METADATA
# title: What the attack paths of GitLab share
# description: |
#   Whether a merge request starts a job, and the secrets of the settings
#   that its pipeline gets. A member always has to start the pipeline of a
#   fork in the parent project. A rule that only accepts the project's own
#   branches keeps strangers out.
package lib.attack.gitlab

# METADATA
# description: The pipeline accepts a merge request.
# scope: document
pipeline_starts([])

pipeline_starts(workflow) if _first(workflow)

# METADATA
# description: Where a merge request starts the job.
starts(job, workflow) := {"file": rule.file, "line": rule.line} if {
	rule := _first(job.rules)
} else := {"file": job.file, "line": job.line} if {
	job.rules == []
	_without_rules(job.only, workflow)
}

_without_rules(only, _) if "merge_requests" in only

_without_rules([], workflow) if workflow != []

_first(rules) := rules[i] if {
	i := min({n | some n, rule in rules; _matches(rule["if"]); not _avoidable(rule)})
	rules[i].when != "never"
}

_avoidable(rule) if {
	rule.when == "never"
	regex.match(`\$CI_MERGE_REQUEST_(TITLE|DESCRIPTION|DRAFT|LABELS|SOURCE_BRANCH_NAME)\b`, rule["if"])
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

# METADATA
# description: A secret of the settings that a merge request pipeline gets.
reachable(v) if {
	not v.protected
	v.environment == "*"
	_secret(v)
}

_secret(v) if v.masked

_secret(v) if v.type == "file"

_secret(v) if regex.match(`(?i)token|secret|passw|credential|(^|_)key`, v.name)

# METADATA
# description: The first step of a path.
entry(name, at) := {
	"kind": "entry",
	"file": at.file,
	"line": at.line,
	"text": $"a merge request starts the job `{name}`",
}

# METADATA
# description: What stops a stranger in every project.
barrier := {
	"kind": "barrier",
	"text": "a member has to start the pipeline of a fork in this project",
}

# METADATA
# description: A secret that the job holds.
target(name) := {
	"kind": "target",
	"text": $"the job holds `{name}`, set in the CI/CD settings",
}
