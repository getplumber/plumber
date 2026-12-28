package gitlab.ci.variables.debug_trace_test

import data.gitlab.ci.variables.debug_trace as policy

var(job, name, value) := {
	"name": name,
	"key": upper(name),
	"value": value,
	"job": job,
	"file": ".gitlab-ci.yml",
	"line": 3,
}

root := "The root `variables:` keyword of the CI configuration"

forbidden := {"forbidden_variables": ["CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"]}

cases := {
	"a job sets a forbidden variable to true": {
		"config": forbidden,
		"variables": [var("build", "CI_DEBUG_TRACE", "true")],
		"want": {"Job `build` sets the debug variable `CI_DEBUG_TRACE` to \"true\"."},
	},
	"names compare case-insensitively, values trimmed and in any case": {
		"config": forbidden,
		"variables": [var("build", "ci_debug_trace", " Yes ")],
		"want": {"Job `build` sets the debug variable `ci_debug_trace` to \" Yes \"."},
	},
	"1 turns it on": {
		"config": forbidden,
		"variables": [var("build", "CI_DEBUG_SERVICES", "1")],
		"want": {"Job `build` sets the debug variable `CI_DEBUG_SERVICES` to \"1\"."},
	},
	"the root variables keyword": {
		"config": forbidden,
		"variables": [var("", "CI_DEBUG_SERVICES", "true")],
		"want": {$"{root} sets the debug variable `CI_DEBUG_SERVICES` to \"true\"."},
	},
	"false leaves it off": {
		"config": forbidden,
		"variables": [var("build", "CI_DEBUG_TRACE", "false")],
		"want": set(),
	},
	"a variable the configuration doesn't forbid": {
		"config": forbidden,
		"variables": [var("build", "OTHER", "true"), var("", "OTHER", "true")],
		"want": set(),
	},
	"no forbidden variable": {
		"config": {"forbidden_variables": []},
		"variables": [var("build", "CI_DEBUG_TRACE", "true")],
		"want": set(),
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": tc.config, "variables": tc.variables}
	{f.message | some f in found} == tc.want
}

test_finding_fields if {
	set := [var("build", "CI_DEBUG_TRACE", "true"), var("", "CI_DEBUG_TRACE", "1")]
	found := policy.deny with input as {"config": forbidden, "variables": set}
	{[f.code, object.get(f, "job", ""), f.file, f.line] | some f in found} == {
		["GL-CI-VARIABLES-1", "build", ".gitlab-ci.yml", 3],
		["GL-CI-VARIABLES-1", "", ".gitlab-ci.yml", 3],
	}
}
