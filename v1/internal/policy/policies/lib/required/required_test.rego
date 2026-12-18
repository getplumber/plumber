package lib.required_test

import data.lib.required

includes := [
	{
		"kind": "template",
		"location": "Jobs/SAST.gitlab-ci.yml",
		"path": "Jobs/SAST.gitlab-ci.yml",
		"alt_path": "Jobs/SAST.gitlab-ci",
	},
	{"kind": "project", "location": "/go.yml", "path": "/go.yml", "template_path": "templates/go/go"},
]

test_names if {
	required.names(includes) == {"Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci", "/go.yml", "templates/go/go"}
}

test_met if not required.missing([["x"], ["templates/go/go", "Jobs/SAST.gitlab-ci"]], required.names(includes))

test_no_group if not required.missing([], set())

test_empty_group_is_never_met if required.missing([[]], set()) == ""

test_missing if required.missing([["a", "/go.yml", "b"], ["c"]], required.names(includes)) == "`a` and `b`, or `c`"

test_listed if required.listed([["a", "b"], ["a", "c"]]) == {"a", "b", "c"}
