package mise.lockfile.committed_test

import data.mise.lockfile.committed

age := {"name": "age", "line": 2}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

changed(changes) := [object.union(config, changes)]

off(path) := {"settings": [{"path": path, "lockfile": false, "line": 5}]}

cases := {
	"committed": {},
	"1001: no lockfile": {
		"configs": changed({"tools": [object.union(age, {"line": 9}), age]}), "lockfile_paths": [],
		"want": {[
			"MISE-LOCKFILE-1", "mise.toml", 2,
			"`mise.toml` declares tools, but its lockfile `mise.lock` isn't committed.",
		]},
	},
	"1001: only an exempted tool": {
		"configs": changed({"tools": [object.union(age, {"name": "jq"})]}),
		"lockfile_paths": [],
	},
	"1001: the lockfile can't be known": {"configs": changed({"lockfile": {"known": false}}), "lockfile_paths": []},
	"1001: an exempted config": {"configs": changed({"path": "examples/mise.toml"}), "lockfile_paths": []},
	"1002: turned off, so nothing else is judged": {
		"configs": changed(off("mise.toml")), "lockfile_paths": [],
		"want": {["MISE-LOCKFILE-2", "mise.toml", 5, "`mise.toml` turns mise lockfiles off with `lockfile = false`."]},
	},
	"1002: turned on": {"configs": changed({"settings": [{"path": "mise.toml", "lockfile": true, "line": 5}]})},
	"1002: by a parent that has its own finding": {"configs": changed(off("a/mise.toml")), "lockfile_paths": []},
	"1002: by an exempted parent": {
		"configs": changed(off("examples/mise.toml")),
		"want": {[
			"MISE-LOCKFILE-2", "mise.toml", 0,
			"`mise.toml` inherits `lockfile = false` from `examples/mise.toml`, so mise lockfiles are off.",
		]},
	},
	"a local config": {"configs": changed({"local": true}), "lockfile_paths": []},
	"a local config that turns lockfiles off": {"configs": changed(object.union(off("mise.toml"), {"local": true}))},
}

tool := object.union(age, {"request": "1", "unquoted": false, "platforms": []})

placed := object.union(config, {
	"project": "", "environment": "",
	"tools": [tool, object.union(tool, {"name": "jq"})],
})

installs := {
	"no lockfile": {"config": placed, "lockfile_paths": []},
	"lockfiles turned off": {"config": object.union(placed, off("mise.toml")), "lockfile_paths": ["mise.lock"]},
	"lockfiles turned off by an exempted parent": {
		"config": object.union(placed, off("examples/mise.toml")),
		"lockfile_paths": ["mise.lock"],
	},
}

test_installs[name] if {
	some name, tc in installs
	found := committed.deny with input as {
		"configs": [tc.config], "lockfile_paths": tc.lockfile_paths,
		"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
	}
	[[install.tool | some install in f.installs] | some f in found] == [["age"]]
}

test_deny[name] if {
	some name, tc in cases
	found := committed.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_paths": object.get(tc, "lockfile_paths", ["mise.lock"]),
		"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
