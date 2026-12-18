package gitlab.pipeline.weakened_security_jobs_test

import data.gitlab.pipeline.weakened_security_jobs as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_weakened_security_jobs if {
	deny := policy.deny with input as inputs.jobs
	{[f.job, f.file, f.line] | some f in deny} == {
		["semgrep-sast", ".gitlab-ci.yml", 4],
		["semgrep-sast", ".gitlab-ci.yml", 5],
		["semgrep-sast", ".gitlab-ci.yml", 8],
		["secret_detection", ".gitlab-ci.yml", 12],
	}
}

test_messages if {
	deny := policy.deny with input as inputs.jobs
	{f.message | some f in deny; f.job == "semgrep-sast"} == {
		"Security job `semgrep-sast` is weakened by `allow_failure: true`, which masks scan failures.",
		"Security job `semgrep-sast` is weakened by `when: manual`, which stops the scan from running automatically.",
		"Security job `semgrep-sast` is weakened by an overridden `rules:` block that stops the job from running.",
	}
}

test_settings_off if {
	off := {"enabled": false}
	deny := policy.deny with input as inputs.jobs
		with input.config.allow_failure_must_be_false as off
		with input.config.when_must_not_be_manual as off
		with input.config.rules_must_not_be_redefined as off
	deny == set()
}

test_no_patterns if {
	deny := policy.deny with input as inputs.jobs with input.config.security_job_patterns as []
	deny == set()
}
