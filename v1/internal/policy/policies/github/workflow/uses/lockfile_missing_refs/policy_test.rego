package github.workflow.uses.lockfile_missing_refs_test

import data.github.workflow.uses.lockfile_missing_refs as policy

cases := {
	"listed": {"entry": {"acme/a@v1": true}, "via": [], "consequences": set()},
	"a step of the workflow": {
		"entry": {}, "via": [],
		"consequences": {"the run doesn't start. Run `gh actions-lock`."},
	},
	"an own action": {
		"entry": {"acme/b@v1": true}, "via": ["$/setup"],
		"consequences": {"the step fails. Run `gh actions-lock`."},
	},
	"an own action by its path": {
		"entry": {"acme/b@v1": true}, "via": ["./setup"],
		"consequences": {"the step fails. Run `gh actions-lock --migrate-local-actions`."},
	},
	"an own action another one calls by its path": {
		"entry": {"acme/b@v1": true}, "via": ["$/setup", "./tools"],
		"consequences": {concat("", [
			"the step fails. Write `$/tools` instead of `./tools` in the action that calls it, ",
			"then run `gh actions-lock`.",
		])},
	},
}

start := "Job `build` uses the action `acme/a@v1`, which the lockfile entry of `ci.yml` doesn't list: "

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as input_of(tc.entry, tc.via)
	{trim_prefix(f.message, start) | some f in found} == tc.consequences
}

test_finding if {
	found := policy.deny with input as input_of({}, [])
	{[f.code, f.file, f.line, f.job] | some f in found} == {["GH-WORKFLOW-USES-11", "f.yml", 5, "build"]}
}

test_names if {
	workflows := ["e.yml", "d.yml", "c.yml", "b.yml", "a.yml"]
	callers := [{"workflow": w, "via": [], "anchor": ""} | some w in workflows]
	lock := {"workflows": {w: {} | some w in workflows}, "dependencies": {}}
	given := object.union(input_of({}, []), {"callers": {"f.yml": callers}, "lockfile": lock})
	found := policy.deny with input as given
	{f.message | some f in found} == {concat("", [
		"Job `build` uses the action `acme/a@v1`, which the lockfile entry of `a.yml`, `b.yml`, `c.yml` and 2 more ",
		"doesn't list: the run doesn't start. Run `gh actions-lock`.",
	])}
}

input_of(entry, via) := {
	"references": [{
		"uses": "acme/a@v1", "file": "f.yml", "line": 5, "job": "build", "workflow": false,
		"revision": "acme/a@v1",
	}],
	"lockfile": {"workflows": {"ci.yml": entry}, "dependencies": {}},
	"callers": {"f.yml": [{"workflow": "ci.yml", "via": via, "anchor": ""}]},
}
