package github.workflow.uses.known_cves_test

import data.github.workflow.uses.known_cves as policy

v(major, minor, patch) := [major, minor, patch, 0, 1, ""]

exact(version) := {"low": version, "high": version}

rc(number) := [4, 1, 3, 0, 0, $"rc{number}"]

moving := {"low": v(4, 0, 0), "high": v(4, 999999, 999999)}

range := [bound(">=", v(4, 0, 0)), bound("<", v(4, 1, 3))]

bound(operator, version) := {"operator": operator, "version": version}

cases := {
	"in the range": {"versions": exact(v(4, 1, 2)), "affected": range, "want": 1},
	"at its start": {"versions": exact(v(4, 0, 0)), "affected": range, "want": 1},
	"at its end": {"versions": exact(v(4, 1, 3)), "affected": range, "want": 0},
	"a pre-release, against a release": {"versions": exact(rc(1)), "affected": range, "want": 0},
	"a pre-release, against a later one": {"versions": exact(rc(1)), "affected": [bound("<", rc(2))], "want": 1},
	"a pre-release, against one of another version": {
		"versions": exact(rc(1)), "affected": [bound("<", [4, 2, 0, 0, 0, "rc1"])],
		"want": 0,
	},
	"a moving tag, partly in the range": {"versions": moving, "affected": range, "want": 0},
	"a moving tag, fully in the range": {"versions": moving, "affected": [bound("<=", v(5, 0, 0))], "want": 1},
	"one version": {"versions": exact(v(1, 2, 3)), "affected": [bound("=", v(1, 2, 3))], "want": 1},
	"after a version": {"versions": exact(v(1, 2, 4)), "affected": [bound(">", v(1, 2, 3))], "want": 1},
	"a version that isn't after": {"versions": exact(v(1, 2, 3)), "affected": [bound(">", v(1, 2, 3))], "want": 0},
	"every version": {"versions": exact(v(1, 2, 3)), "affected": [], "want": 1},
}

test_deny[name] if {
	some name, tc in cases
	advisory := {"id": "GHSA-1", "readable": true, "withdrawn": false, "affected": tc.affected}
	found := policy.deny with input as input_of(tc.versions, [advisory])
	count(found) == tc.want
}

test_no_version if {
	every_version := [{"id": "GHSA-1", "readable": true, "withdrawn": false, "affected": []}]
	branch := {"references": [{"revision": "acme/a@main", "repository": "acme/a"}]}
	given := object.union(input_of(exact(v(1, 0, 0)), every_version), branch)
	found := policy.deny with input as given
	found == set()
}

test_unreadable_range if {
	advisory := {"id": "GHSA-1", "readable": false, "withdrawn": false, "affected": []}
	found := policy.deny with input as input_of(exact(v(1, 0, 0)), [advisory])
	count(found) == 1
}

test_withdrawn if {
	advisory := {"id": "GHSA-1", "readable": true, "withdrawn": true, "affected": []}
	found := policy.deny with input as input_of(exact(v(1, 0, 0)), [advisory])
	found == set()
}

test_finding if {
	found := policy.deny with input as input_of(exact(v(4, 1, 2)), [
		{"id": "GHSA-2", "readable": true, "withdrawn": false, "affected": []},
		{"id": "GHSA-1", "readable": true, "withdrawn": false, "affected": range},
		{"id": "GHSA-1", "readable": true, "withdrawn": false, "affected": []},
	])
	found == {{
		"code": "GH-WORKFLOW-USES-5",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"refs": ["acme/a@v1"],
		"advisories": ["GHSA-1", "GHSA-2"],
		"message": concat("", [
			"Job `build` uses the action `acme/a@v1`, which has published security advisories: ",
			"GHSA-1 (https://github.com/advisories/GHSA-1), GHSA-2 (https://github.com/advisories/GHSA-2).",
		]),
	}}
}

input_of(versions, advisories) := {
	"references": [{
		"uses": "acme/a@v1", "file": "ci.yml", "line": 5, "job": "build", "workflow": false,
		"repository": "acme/a", "revision": "acme/a@v1",
	}],
	"versions": {"acme/a@v1": versions},
	"advisories": {"acme/a": advisories},
}
