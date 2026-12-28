package mise.tasks.required_tasks_test

import data.mise.tasks.required_tasks

lint := {"name": "lint", "alias": ["l"], "files": ["mise.toml"]}

test := {"name": "test", "alias": [], "files": ["mise-tasks/test", "scripts/test"]}

misses(what) := {["MISE-TASKS-1", "mise.toml", 0, $"`mise.toml` doesn't declare the required tasks: missing {what}"]}

remote(name) := {"name": name, "glob": "", "unread": true}

folder(name, fields) := object.union(
	{
		"unread": false, "tasks": [], "includes": [], "includes_from": name,
		"excludes": [], "excludes_from": name, "excludes_unread": false, "disable_paths": [], "skip": [],
	},
	fields,
)

cases := {
	"nothing required": {},
	"by name, by alias or by glob": {"required": ["lint", "l", "li*"], "root": {"tasks": [lint]}},
	"1017: every missing one": {
		"required": ["lint", "test", "l"],
		"root": {"tasks": [test]},
		"want": misses("`lint` and `l`."),
	},
	"a task of an include": {"required": ["test"], "root": {"includes": [{"name": "./t", "glob": "t", "unread": false}]}},
	"1017: an excluded one": {
		"required": ["test"],
		"root": {"includes": [{"name": "./t", "glob": "t", "unread": false}], "excludes": ["scripts/**"]},
		"want": misses("`test`."),
	},
	"1017: an exclude that can't be resolved": {
		"required": ["test"],
		"root": {"includes": [{"name": "./t", "glob": "t", "unread": false}], "excludes_unread": true},
		"want": misses("`test`. Tasks from `./t` weren't read."),
	},
	"1017: a child with its own excludes and the includes of its parent": {
		"required": ["test"],
		"root": {"includes": [{"name": "./t", "glob": "t", "unread": false}], "excludes": ["scripts/**"]},
		"child": {"includes_from": ""},
		"want": misses("`test`."),
	},
	"an exclude leaves the tasks of the config": {"required": ["lint"], "root": {"tasks": [lint], "excludes": ["**"]}},
	"1017: skipped": {"required": ["lint"], "root": {"tasks": [lint], "skip": ["lint"]}, "want": misses("`lint`.")},
	"an alias isn't skipped": {"required": ["lint"], "root": {"tasks": [lint], "skip": ["l"]}},
	"1017: in a folder turned off": {
		"required": ["test"],
		"root": {"tasks": [test], "disable_paths": ["mise-tasks", "mise-tasks/**"]},
		"want": misses("`test`."),
	},
	"1017: what couldn't be read is named": {
		"required": ["lint"],
		"root": {"includes": [remote("git::y"), remote("git::x")]},
		"want": misses("`lint`. Tasks from `git::x` and `git::y` weren't read."),
	},
	"1017: only some of a long list are named": {
		"required": ["lint"],
		"root": {"includes": [remote($"git::{i}") | some i in numbers.range(1, 8)]},
		"want": misses(concat("", [
			"`lint`. Tasks from `git::1` and `git::2` and `git::3` and `git::4` and `git::5` ",
			"and 3 other includes weren't read.",
		])),
	},
	"a config that can't be read": {"required": ["lint"], "root": {"unread": true}},
	"an exempted project": {"required": ["lint"], "exempt": ["*.toml"]},
	"1017: the settings of a project drop the tasks it inherits": {
		"required": ["lint", "test"],
		"root": {"tasks": [lint, test]},
		"child": {"skip": ["lint"], "disable_paths": ["scripts/test"]},
		"want": {[
			"MISE-TASKS-1", "a/mise.toml", 0,
			"`a/mise.toml` doesn't declare the required tasks: missing `lint` and `test`.",
		]},
	},
	"a parent's config that can't be read": {"required": ["lint"], "root": {"unread": true}, "child": {}},
}

test_deny[name] if {
	some name, tc in cases
	children := [{"config": "a/mise.toml", "folders": ["a", ""]} | tc.child]
	found := required_tasks.deny with input as {
		"projects": array.concat([{"config": "mise.toml", "folders": [""]}], children),
		"folders": {"": folder("", object.get(tc, "root", {})), "a": folder("a", object.get(tc, "child", {}))},
		"includes": {"t": [test]},
		"config": {"required": object.get(tc, "required", []), "exempt_paths": object.get(tc, "exempt", [])},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
