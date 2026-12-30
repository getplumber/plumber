package mise.lockfile.locked_tools_test

import data.mise.lockfile.locked_tools

age := {"name": "age", "request": "1", "unquoted": false, "line": 2, "locked": true}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

changed(changes) := [object.union(config, changes)]

unlocked(changes) := changed({"tools": [object.union_n([age, {"locked": false}, changes])]})

asdf := {
	"path": ".tool-versions", "known": true, "declared": {"node": {}},
	"tools": [{"name": "nodejs", "mise_name": "node", "line": 3}, {"name": "go", "mise_name": "go", "line": 4}],
}

cases := {
	"locked": {},
	"1003: no entry": {
		"configs": unlocked({}),
		"want": {["MISE-LOCKFILE-3", "mise.toml", 2, "Tool `age` = `1` has no entry in `mise.lock`."]},
	},
	"1003: no version": {
		"configs": unlocked({"request": " "}),
		"want": {["MISE-LOCKFILE-3", "mise.toml", 2, "Tool `age` can't be matched to `mise.lock`: it has no version."]},
	},
	"1003: a number": {
		"configs": unlocked({"unquoted": true}),
		"want": {[
			"MISE-LOCKFILE-3", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: the version isn't a quoted string, which mise rejects.",
		]},
	},
	"1003: a template": {
		"configs": unlocked({"request": "{{ env.AGE }}"}),
		"want": {[
			"MISE-LOCKFILE-3", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: the version is a template, which only mise can resolve.",
		]},
	},
	"1003: format 0": {
		"configs": unlocked({}), "lockfile_versions": {"mise.lock": 0},
		"want": {[
			"MISE-LOCKFILE-3", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: its format 0 records no specifiers.",
		]},
	},
	"1009: a tool mise never locks": {
		"tool_versions": [asdf],
		"want": {[
			"MISE-LOCKFILE-4", ".tool-versions", 4,
			"`.tool-versions` declares `go`, which mise reads but never locks.",
		]},
	},
	"1009: what isn't judged": {"tool_versions": [
		object.union(asdf, {"known": false}),
		object.union(asdf, {"path": "examples/.tool-versions"}),
		object.union(asdf, {"tools": [{"name": "jq", "mise_name": "jq", "line": 1}]}),
	]},
	"1003: the committed check reports the missing lockfile": {"configs": unlocked({}), "lockfile_versions": {}},
	"1003: an exempted tool": {"configs": unlocked({"name": "jq"})},
	"1003: an exempted config": {"configs": [object.union(c, {"path": "examples/mise.toml"}) | some c in unlocked({})]},
	"1003: a local config": {"configs": [object.union(c, {"local": true}) | some c in unlocked({})]},
}

test_installs if {
	tool := {"request": "1", "platforms": [], "locked": false}
	file := object.union(asdf, {"project": "", "tools": [object.union(asdf.tools[1], {
		"request": "1.26", "unquoted": false, "platforms": [],
	})]})
	found := locked_tools.deny with input as {
		"configs": changed({"project": "", "environment": "", "tools": [object.union(age, tool)]}),
		"lockfile_versions": {"mise.lock": 5}, "tool_versions": [file],
		"config": {"exempt_packages": [], "exempt_paths": []},
	}
	{install.tool | some f in found; some install in f.installs} == {"age", "go"}
}

test_deny[name] if {
	some name, tc in cases
	found := locked_tools.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_versions": object.get(tc, "lockfile_versions", {"mise.lock": 5}),
		"tool_versions": object.get(tc, "tool_versions", []),
		"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
