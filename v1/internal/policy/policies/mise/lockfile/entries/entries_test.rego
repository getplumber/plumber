package mise.lockfile.entries_test

import data.mise.lockfile.entries

age := {"name": "age", "entry": "age 1"}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

locked := {"name": "age", "version": "1.3.2"}

cases := {
	"an entry": {"config": {}, "installed": {["mise.toml", "age"]}, "locked": {["mise.lock", locked]}},
	"no entry": {
		"config": {"tools": [{"name": "age", "entry": ""}]},
		"installed": {["mise.toml", "age"]}, "locked": set(),
	},
	"an exempted tool": {"config": {"tools": [{"name": "jq", "entry": "age 1"}]}, "installed": set(), "locked": set()},
	"an exempted config": {"config": {"path": "examples/mise.toml"}, "installed": set(), "locked": set()},
	"a local config": {"config": {"local": true}, "installed": set(), "locked": set()},
}

given(changes) := {
	"configs": [object.union(config, changes)],
	"lockfiles": {"mise.lock": {"age 1": locked}},
	"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
}

test_installed[name] if {
	some name, tc in cases
	found := entries.installed with input as given(tc.config)
	got := {[config.path, tool.name] | some [config, tool] in found}
	want := tc.installed
	got == want
}

test_locked[name] if {
	some name, tc in cases
	got := entries.locked with input as given(tc.config)
	want := tc.locked
	got == want
}

test_named if entries.named(locked) == "`age` 1.3.2"

test_names if entries.names(["a", "b"]) == "`a` and `b`"
