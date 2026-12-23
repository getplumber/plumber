package gitlab.pipeline.weakened_security_jobs_test

import data.gitlab.pipeline.weakened_security_jobs as policy

on := {
	"security_job_patterns": ["*-sast", "secret_detection"],
	"allow_failure_must_be_false": true,
	"when_must_not_be_manual": true,
	"rules_must_not_be_redefined": true,
}

kw(value, line) := {"value": value, "file": ".gitlab-ci.yml", "line": line}

job(name, origin, fields) := object.union(
	{"name": name, "file": ".gitlab-ci.yml", "line": 1, "origin": origin, "overrides": [], "rules": []},
	fields,
)

cases := {
	"allow_failure true": {"job": job("semgrep-sast", "template", {"allow_failure": kw("true", 4)}), "want": {4}},
	"allow_failure false": {"job": job("semgrep-sast", "template", {"allow_failure": kw("false", 4)}), "want": set()},
	"when manual": {"job": job("semgrep-sast", "template", {"when": kw("manual", 5)}), "want": {5}},
	"when on_success": {"job": job("semgrep-sast", "template", {"when": kw("on_success", 5)}), "want": set()},
	"the first blocking rule of a hardcoded job": {
		"job": job("semgrep-sast", "hardcoded", {"rules": [kw("on_success", 7), kw("never", 8), kw("manual", 9)]}),
		"want": {8},
	},
	"rules the project redefines over a template": {
		"job": job("secret_detection", "template", {"overrides": ["rules", "when"], "rules": [kw("never", 12)]}),
		"want": {12},
	},
	"rules the project redefines in a template the job extends": {
		"job": job("secret_detection", "template", {"own_rules": true, "rules": [kw("never", 14)]}),
		"want": {14},
	},
	"a template's own rules": {"job": job("kics-iac-sast", "template", {"rules": [kw("never", 3)]}), "want": set()},
	"other keys redefined": {
		"job": job("bandit-sast", "template", {"overrides": ["variables"], "rules": [kw("manual", 6)]}),
		"want": set(),
	},
	"a job no pattern matches": {"job": job("build", "hardcoded", {"when": kw("manual", 2)}), "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"jobs": [tc.job], "config": on}
	{f.line | some f in found} == tc.want
}

weak := job(
	"semgrep-sast", "hardcoded",
	{"allow_failure": kw("true", 4), "when": kw("manual", 5), "rules": [kw("never", 8)]},
)

test_messages if {
	found := policy.deny with input as {"jobs": [weak], "config": on}
	{f.message | some f in found} == {
		"Security job `semgrep-sast` is weakened by `allow_failure: true`, which masks scan failures.",
		"Security job `semgrep-sast` is weakened by `when: manual`, which stops the scan from running automatically.",
		"Security job `semgrep-sast` is weakened by an overridden `rules:` block that stops the job from running.",
	}
}

test_settings_off if {
	off := object.union(on, {
		"allow_failure_must_be_false": false,
		"when_must_not_be_manual": false,
		"rules_must_not_be_redefined": false,
	})
	found := policy.deny with input as {"jobs": [weak], "config": off}
	found == set()
}
