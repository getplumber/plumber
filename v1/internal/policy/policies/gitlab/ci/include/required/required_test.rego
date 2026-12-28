package gitlab.ci.include.required_test

import data.gitlab.ci.include.required

includes := [
	{"location": "Jobs/SAST.gitlab-ci.yml", "names": ["Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci"]},
	{"location": "/go.yml", "names": ["/go.yml", "templates/go/go"]},
]

job(name, overrides) := {
	"name": name, "file": ".gitlab-ci.yml", "line": 4,
	"include": "/go.yml", "overrides": overrides, "in_include": true,
}

test_met if not required.missing([["x"], ["templates/go/go", "Jobs/SAST.gitlab-ci"]], includes)

test_missing if required.missing([["a", "/go.yml", "b"], ["c"]], includes) == "`a` and `b`, or `c`"

test_redefined if {
	extended := object.union(job("go-extended", ["script"]), {"in_include": false})
	jobs := [job("go-build", ["script", "stage"]), job("go-test", []), extended]
	found := required.redefined([["templates/go/go"], ["x"]], includes, jobs)
	found == {{"name": "templates/go/go", "job": job("go-build", ["script", "stage"]), "keys": "`script`, `stage`"}}
}
