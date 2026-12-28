package gitlab.ci.include.required_components_test

import data.gitlab.ci.include.required_components as policy

includes := [
	{"location": "$CI_SERVER_FQDN/c/go/go@2", "names": ["c/go/go", "$CI_SERVER_FQDN/c/go/go@2"]},
	{"location": "x/sast", "names": ["x/sast"]},
]

job(name, file, line, overrides) := {
	"name": name, "file": file, "line": line,
	"origin": "x", "include": includes[0].location, "overrides": overrides, "in_include": true,
}

jobs := [job("go-build", ".gitlab-ci.yml", 4, ["script", "stage"]), job("go-test", "https://h/go.yml", 9, [])]

overridden := {
	"code": "GL-CI-INCLUDE-7",
	"file": ".gitlab-ci.yml",
	"line": 4,
	"job": "go-build",
	"message": "Job `go-build` redefines `script`, `stage` of the required component `c/go/go`.",
}

cases := {
	"a group met, with a job redefined": {"groups": [["c/go/go", "x/sast"]], "want": {overridden}},
	"a group met, with no job redefined": {"groups": [["x/sast"]], "want": set()},
	"no group met": {
		"groups": [["a", "x/sast"], ["b"]],
		"want": {{
			"code": "GL-CI-INCLUDE-6",
			"file": ".gitlab-ci.yml",
			"line": 0,
			"message": "The pipeline includes none of the required components: it misses `a`, or `b`.",
		}},
	},
	"no requirement": {"groups": [], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {
		"file": ".gitlab-ci.yml",
		"includes": includes,
		"jobs": jobs,
		"config": {"required_groups": tc.groups},
	}
	found == tc.want
}
