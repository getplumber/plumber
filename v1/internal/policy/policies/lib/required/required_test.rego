package lib.required_test

import data.lib.required

present := {"Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci", "/go.yml", "templates/go/go"}

test_met if not required.missing([["x"], ["templates/go/go", "Jobs/SAST.gitlab-ci"]], present)

test_no_group if not required.missing([], set())

test_empty_group_is_never_met if required.missing([[]], set()) == ""

test_missing if required.missing([["a", "/go.yml", "b"], ["c"]], present) == "`a` and `b`, or `c`"

test_listed if required.listed([["a", "b"], ["a", "c"]]) == {"a", "b", "c"}
