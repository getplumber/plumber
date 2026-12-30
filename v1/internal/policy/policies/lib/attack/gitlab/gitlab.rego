# METADATA
# title: What the attack paths of GitLab share
# description: |
#   Whether a merge request starts a job, and the secrets of the settings
#   that its pipeline gets. A member always has to start the pipeline of a
#   fork in the parent project. A rule that only sometimes matches, on the
#   changed files or on a text a stranger writes, doesn't stop them. A rule that only accepts the project's own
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
	not "merge_requests" in job.except
	_without_rules(job.only, workflow)
}

_without_rules(only, _) if "merge_requests" in only

_without_rules([], workflow) if workflow != []

_first(rules) := rules[i] if {
	i := min({n | some n, rule in rules; _decides(rule)})
	rules[i].when != "never"
}

_decides(rule) if {
	rule.when == "never"
	rule.starts == "yes"
	not rule.partial
}

_decides(rule) if {
	rule.when != "never"
	_can_start(rule)
}

_can_start(rule) if rule.starts == "yes"

_can_start(rule) if {
	rule.starts == "maybe"
	regex.match(`\$\{?CI_MERGE_REQUEST_|merge_request_event`, rule["if"])
}

# METADATA
# description: A secret of the settings that a job of this environment gets in a merge request pipeline.
reachable(v, environment) if {
	not v.protected
	glob.match(v.environment, null, environment)
	_secret(v)
}

_secret(v) if v.masked

_secret(v) if v.type == "file"

_secret(v) if regex.match(_secret_name, v.name)

_secret_name := `(?i)token|secret|passw|credential|key(s|store|file|pass)?\d*(_|$)|(^|_)(pass|pwd|pat)(_|$)`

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
goal(name) := {
	"kind": "goal",
	"text": $"the job holds `{name}`, set in the CI/CD settings",
}
