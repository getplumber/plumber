package github.workflow.uses.lockfile_test

import data.github.workflow.uses.lockfile

ci := {"workflow": "ci.yml", "via": [], "anchor": ""}

own := {"workflow": "ci.yml", "via": ["./setup"], "anchor": ""}

remote := {"workflow": "ci.yml", "via": ["acme/b@v1"], "anchor": "acme/b@v1"}

cases := {
	"listed": {"entry": {"acme/a@v1"}, "dependencies": {"acme/a@v1"}, "callers": [ci], "locked": true, "missing": 0},
	"not listed": {"entry": {"acme/b@v1"}, "dependencies": {"acme/a@v1"}, "callers": [ci], "locked": false, "missing": 1},
	"listed without a dependency": {
		"entry": {"acme/a@v1"}, "dependencies": set(), "callers": [ci],
		"locked": false, "missing": 0,
	},
	"another workflow": {
		"entry": {"acme/a@v1"}, "dependencies": {"acme/a@v1"},
		"callers": [ci, {"workflow": "cd.yml", "via": [], "anchor": ""}],
		"locked": false, "missing": 0,
	},
	"no caller": {"entry": {"acme/a@v1"}, "dependencies": {"acme/a@v1"}, "callers": [], "locked": false, "missing": 0},
	"own action, empty entry": {"entry": set(), "dependencies": set(), "callers": [own], "locked": false, "missing": 0},
	"own action, not listed": {
		"entry": {"acme/b@v1"}, "dependencies": set(), "callers": [own],
		"locked": false, "missing": 1,
	},
	"workflow, empty entry": {"entry": set(), "dependencies": set(), "callers": [ci], "locked": false, "missing": 1},
	"through a locked action": {
		"entry": {"acme/b@v1"}, "dependencies": {"acme/a@v1", "acme/b@v1"}, "callers": [remote],
		"locked": true, "missing": 0,
	},
	"through an action that isn't locked": {
		"entry": {"acme/a@v1"}, "dependencies": {"acme/a@v1", "acme/b@v1"}, "callers": [remote],
		"locked": false, "missing": 0,
	},
}

step := {"local": false, "revision": "acme/a@v1", "file": "f.yml", "workflow": false}

test_lockfile[name] if {
	some name, tc in cases
	given := {
		"callers": {"f.yml": tc.callers},
		"lockfile": {
			"workflows": {"ci.yml": {revision: true | some revision in tc.entry}},
			"dependencies": {revision: true | some revision in tc.dependencies},
		},
	}
	locked := {true | lockfile.locked(step) with input as given}
	locked == {true | tc.locked}
	missing := lockfile.missing(step) with input as given
	count(missing) == tc.missing
}

exempt := {
	"a call": {"workflow": true},
	"a path": {"local": true},
}

unlisted := {"callers": {"f.yml": [ci]}, "lockfile": {"workflows": {"ci.yml": {}}, "dependencies": {}}}

test_missing_exempt[name] if {
	some name, change in exempt
	missing := lockfile.missing(object.union(step, change)) with input as unlisted
	missing == set()
}
