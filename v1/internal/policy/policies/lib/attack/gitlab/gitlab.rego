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
# description: The pipeline also runs outside merge requests.
# scope: document
pipeline_outside([])

pipeline_outside(workflow) if _outside(workflow)

# METADATA
# description: The job also runs outside merge requests, such as on a branch or a tag.
# scope: document
outside(job) if _outside(job.rules)

outside(job) if {
	job.rules == []
	job.only == []
	not _feature_only(job.except)
}

outside(job) if {
	job.rules == []
	not _feature_only(job.except)
	some ref in job.only
	ref != "merge_requests"
}

# METADATA
# description: The job also runs on a branch or a tag that may not be protected.
# scope: document
unprotected_outside(job) if {
	_leaves_a_ref(job.except)
	job.only == []
}

unprotected_outside(job) if {
	_leaves_a_ref(job.except)
	some ref in job.only
	not ref in {"merge_requests", "main", "master"}
	not ref in job.except
}

_leaves_a_ref(except) if {
	some ref in {"branches", "tags"}
	not ref in except
}

# METADATA
# description: GitLab's own components.
official := {"gitlab.com/components/", "gitlab.com/gitlab-org/"}

_feature_only(except) if {
	"tags" in except
	some ref in except
	ref in {"branches", "main", "master"}
}

_outside(rules) if {
	some i, rule in rules
	rule.when != "never"
	rule.outside != "no"
	every earlier in array.slice(rules, 0, i) {
		not _never_outside(earlier)
	}
}

_never_outside(rule) if {
	rule.when == "never"
	rule.outside == "yes"
	not rule.partial
}

# METADATA
# description: The line of the job that runs the repository's files, with the doubt when nothing proves it.
running(scripts) := [script, doubt] if {
	[_, _, script, doubt] := min({[count(stops), n, line, stops] |
		some n, line in scripts
		stops := _doubts(line)
	})
}

_doubts(script) := [] if {
	data.lib.attack.runs_code(script.commands)
} else := [{
	"kind": "barrier",
	"file": script.file,
	"line": script.line,
	"text": "nothing proves that this line runs their code",
}] if {
	not _harmless(script)
}

_harmless(script) if {
	script.parsed
	data.lib.attack.harmless(script.commands)
}

# METADATA
# description: A secret of the settings that a job of this environment gets in a merge request pipeline.
reachable(v, environment) if {
	not v.protected
	held(v, environment)
}

# METADATA
# description: A secret of the settings that a job of this environment gets on a protected branch.
held(v, environment) if {
	glob.match(v.environment, null, environment)
	secret(v)
}

# METADATA
# description: |
#   The secrets of the settings that the job gets. On a protected branch, it
#   gets all those of its environment. Elsewhere, only the unprotected ones.
gets(job, workflow, variables) := {v | some v in variables; held(v, job.environment)} if {
	pipeline_outside(workflow)
	outside(job)
} else := {v | some v in variables; reachable(v, job.environment)} if {
	_unprotected(job, workflow)
}

_unprotected(job, workflow) if {
	pipeline_outside(workflow)
	job.rules == []
	unprotected_outside(job)
}

_unprotected(job, workflow) if {
	pipeline_starts(workflow)
	starts(job, workflow)
}

# METADATA
# description: The variable looks like a secret.
# scope: document
secret(v) if v.masked

secret(v) if v.type == "file"

secret(v) if regex.match(_secret_name, v.name)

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
	"technique": data.lib.attack.techniques.steal_secret,
}
