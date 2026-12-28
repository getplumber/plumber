package gitlab.ci.variables.overridden_variables_test

import data.gitlab.ci.variables.overridden_variables as policy

var(job, name, own) := {"name": name, "value": "true", "job": job, "file": "ci/own.yml", "line": 3, "own": own}

controlled := {"variables": ["SAST_DISABLED", "DAST_DISABLED"]}

root := "The root `variables:` keyword of the CI configuration"

cases := {
	"a job of the project's files": {
		"variables": [var("own", "SAST_DISABLED", true)],
		"want": {"Job `own` overrides the controlled variable `SAST_DISABLED` with \"true\"."},
	},
	"the root variables keyword": {
		"variables": [var("", "DAST_DISABLED", true)],
		"want": {$"{root} overrides the controlled variable `DAST_DISABLED` with \"true\"."},
	},
	"a template or component sets it": {
		"variables": [var("template", "SAST_DISABLED", false), var("", "SAST_DISABLED", false)],
		"want": set(),
	},
	"names compare as written": {
		"variables": [var("case", "sast_disabled", true)],
		"want": set(),
	},
	"a variable the configuration doesn't control": {
		"variables": [var("own", "OTHER", true)],
		"want": set(),
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": controlled, "variables": tc.variables}
	{f.message | some f in found} == tc.want
}

test_finding_fields if {
	set := [var("own", "SAST_DISABLED", true), var("", "DAST_DISABLED", true)]
	found := policy.deny with input as {"config": controlled, "variables": set}
	{[f.code, object.get(f, "job", ""), f.file, f.line] | some f in found} == {
		["GL-CI-VARIABLES-2", "own", "ci/own.yml", 3],
		["GL-CI-VARIABLES-2", "", "ci/own.yml", 3],
	}
}
