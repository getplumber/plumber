package gitlab.pipeline.required_test

import data.gitlab.pipeline.required

includes := [
	{"location": "Jobs/SAST.gitlab-ci.yml", "names": ["Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci"]},
	{"location": "/go.yml", "names": ["/go.yml", "templates/go/go"]},
]

job(name, overrides) := {
	"name": name, "file": ".gitlab-ci.yml", "line": 4,
	"include": "/go.yml", "overrides": overrides, "in_include": true,
}

test_met if not required.missing([["x"], ["templates/go/go", "Jobs/SAST.gitlab-ci"]], includes)

test_no_group if not required.missing([], includes)

test_empty_group_is_never_met if required.missing([[]], []) == ""

test_missing if required.missing([["a", "/go.yml", "b"], ["c"]], includes) == "`a` and `b`, or `c`"

test_listed if required.listed([["a", "b"], ["a", "c"]]) == {"a", "b", "c"}

test_redefined if {
	extended := object.union(job("go-extended", ["script"]), {"in_include": false})
	jobs := [job("go-build", ["script", "stage"]), job("go-test", []), extended]
	found := required.redefined([["templates/go/go"], ["x"]], includes, jobs)
	found == {{"name": "templates/go/go", "job": job("go-build", ["script", "stage"]), "keys": "`script`, `stage`"}}
}
