# METADATA
# title: Security jobs must not be weakened
# description: |
#   A job whose name matches security_job_patterns must run on every pipeline
#   and fail it when the scan fails: no `allow_failure: true`, no
#   `when: manual`, and no rule with `when: never` or `when: manual` in a
#   `rules:` block the project wrote, in its own job, over an included one or
#   in a template the job extends.
package gitlab.ci.jobs.weakened_security_jobs

# METADATA
# title: Weakened security job
# entrypoint: true
# description: A security job is weakened by allow_failure, when or its rules (GL-CI-JOBS-2).
deny contains {
	"code": "GL-CI-JOBS-2",
	"file": job.allow_failure.file,
	"line": job.allow_failure.line,
	"job": job.name,
	"message": $"Security job `{job.name}` is weakened by `allow_failure: true`, which masks scan failures.",
} if {
	_on("allow_failure_must_be_false")
	some job in _security_jobs
	lower(job.allow_failure.value) == "true"
}

deny contains {
	"code": "GL-CI-JOBS-2",
	"file": job.when.file,
	"line": job.when.line,
	"job": name,
	"message": $"Security job `{name}` is weakened by `when: manual`, which stops the scan from running automatically.",
} if {
	_on("when_must_not_be_manual")
	some job in _security_jobs
	name := job.name
	job.when.value == "manual"
}

deny contains {
	"code": "GL-CI-JOBS-2",
	"file": rule.file,
	"line": rule.line,
	"job": job.name,
	"message": $"Security job `{job.name}` is weakened by an overridden `rules:` block that stops the job from running.",
} if {
	_on("rules_must_not_be_redefined")
	some job in _security_jobs
	_rules_redefined(job)
	rule := _first_blocking_rule(job.rules)
}

_security_jobs contains job if {
	some job in input.jobs
	some pattern in input.config.security_job_patterns
	glob.match(pattern, null, job.name)
}

_on(setting) if input.config[setting]

_rules_redefined(job) if job.origin in {"hardcoded", "local", "project"}

_rules_redefined(job) if "rules" in job.overrides

_rules_redefined(job) if job.own_rules

_first_blocking_rule(rules) := blocking[0] if {
	blocking := [r | some r in rules; r.value in {"never", "manual"}]
	blocking != []
}
