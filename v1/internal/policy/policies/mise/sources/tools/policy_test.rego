package mise.sources.tools_test

import data.mise.sources.tools

trusted_tools := ["core:*", "aqua:FiloSottile/*"]

backend := {"name": "aqua:filosottile/age", "options": [], "line": 4}

age := {"name": "age", "entry": "age 1", "line": 2, "options": []}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

changed(tool, changes) := [object.union_n([config, {"tools": [object.union(age, tool)]}, changes])]

unlocked := {"entry": ""}

off := {"settings": [{"path": "mise.toml", "lockfile": false, "line": 1}]}

unknown := {"lockfile": {"known": false}}

untrusted(tool, name) := ["MISE-SOURCES-1", "mise.toml", 2, $"Tool `{tool}` is `{name}`, which isn't a trusted tool."]

no_entry := {[
	"MISE-SOURCES-1", "mise.toml", 2,
	"Tool `age` can't be traced to a backend: no entry in `mise.lock` records it.",
]}

cases := {
	"trusted, whatever the case": {},
	"1013: not trusted": {
		"backends": [object.union(backend, {"name": "github:cli/cli"})],
		"want": {untrusted("age", "github:cli/cli")},
	},
	"1013: the lockfile moves a trusted key to another backend": {
		"configs": changed({"name": "core:age"}, {}), "backends": [{"name": "x:y", "options": [], "line": 4}],
		"want": {untrusted("core:age", "x:y")},
	},
	"1013: one entry of several isn't trusted": {
		"backends": [backend, {"name": "x:y", "options": [], "line": 9}],
		"want": {untrusted("age", "x:y")},
	},
	"1013: a key that names its backend needs no entry": {
		"configs": changed({"name": "x:y", "entry": ""}, {}),
		"want": {untrusted("x:y", "x:y")},
	},
	"1013: an exempted tool": {"configs": changed({"name": "jq", "entry": ""}, off)},
	"1013: an exempted config": {"configs": changed(unlocked, object.union(off, {"path": "examples/mise.toml"}))},
	"1013: the locked_tools check reports the missing entry": {"configs": changed(unlocked, {})},
	"1013: the locked_tools check doesn't run": {
		"configs": changed(unlocked, {}), "running": ["lockfile.committed"], "want": no_entry,
	},
	"1013: the lockfile control doesn't judge a local config": {
		"configs": changed(unlocked, {"local": true}), "want": no_entry,
	},
	"1013: lockfiles are off": {"configs": changed(unlocked, off), "want": no_entry},
	"1013: an entry with no backend": {
		"backends": [],
		"want": {[
			"MISE-SOURCES-1", "mise.toml", 2,
			"Tool `age` can't be traced to a backend: its entry in `mise.lock` records none.",
		]},
	},
	"1013: the run lists the lockfile as unread": {"configs": changed(unlocked, unknown), "unread": ["mise.lock"]},
	"1013: the run lists a config that may move the lockfile": {
		"configs": changed(unlocked, unknown), "unread": [".mise.toml"],
	},
	"1013: an exempted config may move the lockfile, and nothing says it": {
		"configs": changed(unlocked, unknown), "unread": ["examples/mise.toml"],
		"want": no_entry,
	},
	"1013: the committed check reports the missing lockfile": {
		"configs": changed(unlocked, {}), "lockfile_sources": {}, "running": ["lockfile.committed"],
	},
	"1013: the committed check doesn't run": {
		"configs": changed(unlocked, {}), "lockfile_sources": {}, "running": ["lockfile.locked_tools"], "want": no_entry,
	},
}

test_deny[name] if {
	some name, tc in cases
	entry := {"backends": object.get(tc, "backends", [backend]), "downloads": object.get(tc, "downloads", [])}
	locked := {"entries": {"age 1": entry}, "conda_packages": object.get(tc, "conda", [])}
	found := tools.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_sources": object.get(tc, "lockfile_sources", {"mise.lock": locked}),
		"running": object.get(tc, "running", ["lockfile.committed", "lockfile.locked_tools"]),
		"unread": object.get(tc, "unread", []),
		"config": object.union(
			{
				"trusted_tools": trusted_tools,
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
