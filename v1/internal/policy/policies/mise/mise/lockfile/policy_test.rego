package mise.mise.lockfile_test

import data.mise.mise.lockfile

settings := {
	"require_checksums": false,
	"require_provenance": [],
	"trusted_provenance": ["slsa", "cosign"],
	"required_platforms": [],
	"minimum_lockfile_version": 0,
	"exempt_packages": ["jq"],
	"exempt_paths": ["examples/**"],
}

checksums := {"require_checksums": true}

linux := {"name": "linux-x64", "url": "u", "checksum": "c", "provenance": ["slsa"], "line": 7}

entry := {
	"name": "age", "version": "1.3.2", "backend": "aqua:a/age", "line": 3,
	"platforms": [linux], "unsupported_platforms": [],
}

age := {"name": "age", "request": "1", "unquoted": false, "os": [], "line": 2, "entry": "age 1"}

config := {"path": "mise.toml", "tools": [age], "lockfile": {"path": "mise.lock", "known": true}, "settings": []}

changed(changes) := [object.union(config, changes)]

unlocked(changes) := changed({"tools": [object.union_n([age, {"entry": ""}, changes])]})

on(selectors) := changed({"tools": [object.union(age, {"os": selectors})]})

locks(changes) := {"mise.lock": {"version": 5, "line": 1, "entries": {"age 1": object.union(entry, changes)}}}

platform(changes) := locks({"platforms": [object.union(linux, changes)]})

off(path) := {"settings": [{"path": path, "lockfile": false, "line": 5}]}

asdf := {
	"path": ".tool-versions", "known": true, "declared": {"node": {}},
	"tools": [{"name": "nodejs", "mise_name": "node", "line": 3}, {"name": "go", "mise_name": "go", "line": 4}],
}

required(names) := {"required_platforms": names}

cases := {
	"locked": {"settings": object.union_n([checksums, required(["linux-x64"]), {
		"require_provenance": ["*"],
		"minimum_lockfile_version": 5,
	}])},
	"1001: no lockfile": {
		"configs": changed({"tools": [object.union(age, {"line": 9}), age]}), "lockfiles": {},
		"want": {["ISSUE-1001", "mise.toml", 2, "`mise.toml` declares tools, but its lockfile `mise.lock` isn't committed."]},
	},
	"1001: only an exempted tool": {"configs": changed({"tools": [object.union(age, {"name": "jq"})]}), "lockfiles": {}},
	"1001: the lockfile can't be known": {"configs": changed({"lockfile": {"known": false}}), "lockfiles": {}},
	"1001: an exempted config": {"configs": changed({"path": "examples/mise.toml"}), "lockfiles": {}},
	"1001: a local config": {
		"configs": changed({"path": "mise.local.toml"}), "lockfiles": {}, "local_configs": ["mise.local.toml"],
		"want": {[
			"ISSUE-1019", "mise.local.toml", 0,
			"`mise.local.toml` is a mise local config, and it's committed: every clone and CI run loads it.",
		]},
	},
	"1002: turned off, so nothing else is judged": {
		"configs": changed(off("mise.toml")), "lockfiles": {},
		"want": {["ISSUE-1002", "mise.toml", 5, "`mise.toml` turns mise lockfiles off with `lockfile = false`."]},
	},
	"1002: turned on": {"configs": changed({"settings": [{"path": "mise.toml", "lockfile": true, "line": 5}]})},
	"1002: by a parent that has its own finding": {"configs": changed(off("a/mise.toml")), "lockfiles": {}},
	"1002: by an exempted parent": {
		"configs": changed(off("examples/mise.toml")),
		"want": {[
			"ISSUE-1002", "mise.toml", 0,
			"`mise.toml` inherits `lockfile = false` from `examples/mise.toml`, so mise lockfiles are off.",
		]},
	},
	"1003: no entry": {
		"configs": unlocked({}),
		"want": {["ISSUE-1003", "mise.toml", 2, "Tool `age` = `1` has no entry in `mise.lock`."]},
	},
	"1003: no version": {
		"configs": unlocked({"request": " "}),
		"want": {["ISSUE-1003", "mise.toml", 2, "Tool `age` can't be matched to `mise.lock`: it has no version."]},
	},
	"1003: a number": {
		"configs": unlocked({"unquoted": true}),
		"want": {[
			"ISSUE-1003", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: the version isn't a quoted string, which mise rejects.",
		]},
	},
	"1003: a template": {
		"configs": unlocked({"request": "{{ env.AGE }}"}),
		"want": {[
			"ISSUE-1003", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: the version is a template, which only mise can resolve.",
		]},
	},
	"1003: format 0": {
		"configs": unlocked({}), "lockfiles": {"mise.lock": {"version": 0, "line": 0, "entries": {}}},
		"want": {[
			"ISSUE-1003", "mise.toml", 2,
			"Tool `age` can't be matched to `mise.lock`: its format 0 records no specifiers.",
		]},
	},
	"1004: no checksum": {
		"lockfiles": platform({"checksum": ""}), "settings": checksums,
		"want": {["ISSUE-1004", "mise.lock", 7, "`age` 1.3.2 is locked for `linux-x64` without a checksum."]},
	},
	"1004: checksums aren't required": {"lockfiles": platform({"checksum": ""})},
	"1005: kinds that aren't trusted": {
		"lockfiles": platform({"provenance": ["gpg", "minisign", "slsa"]}),
		"want": {[
			"ISSUE-1005", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` with an untrusted provenance: `gpg` and `minisign`.",
		]},
	},
	"1006: no provenance": {
		"lockfiles": platform({"provenance": []}), "settings": {"require_provenance": ["aqua:*"]},
		"want": {[
			"ISSUE-1006", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` from `aqua:a/age` without provenance.",
		]},
	},
	"1006: another backend": {"lockfiles": platform({"provenance": []}), "settings": {"require_provenance": ["github:*"]}},
	"1007: one finding for every missing platform": {
		"settings": required(["linux-x64", "macos-arm64", "windows-x64"]),
		"want": {["ISSUE-1007", "mise.lock", 3, "`age` 1.3.2 isn't locked for `macos-arm64` and `windows-x64`."]},
	},
	"1007: a tool that locks no download": {"lockfiles": locks({"platforms": []}), "settings": required(["linux-x64"])},
	"1007: a platform the tool has no build for": {
		"lockfiles": locks({"unsupported_platforms": ["windows-x64"]}),
		"settings": required(["windows-x64"]),
	},
	"1007: a platform the tool isn't installed on": {
		"configs": on([{"name": "linux", "arch": ""}, {"name": "macos", "arch": "x64"}]),
		"settings": required(["linux-arm64", "macos-arm64", "windows-x64"]),
		"want": {["ISSUE-1007", "mise.lock", 3, "`age` 1.3.2 isn't locked for `linux-arm64`."]},
	},
	"1007: unix is every system but Windows": {
		"configs": on([{"name": "unix", "arch": ""}]),
		"settings": required(["macos-arm64", "windows-x64"]),
		"want": {["ISSUE-1007", "mise.lock", 3, "`age` 1.3.2 isn't locked for `macos-arm64`."]},
	},
	"1008: an old format": {
		"settings": {"minimum_lockfile_version": 6},
		"want": {["ISSUE-1008", "mise.lock", 1, "The lockfile has format 5, older than the required format 6."]},
	},
	"1009: a tool mise never locks": {
		"tool_versions": [asdf],
		"want": {["ISSUE-1009", ".tool-versions", 4, "`.tool-versions` declares `go`, which mise reads but never locks."]},
	},
	"1009: what isn't judged": {"tool_versions": [
		object.union(asdf, {"known": false}),
		object.union(asdf, {"path": "examples/.tool-versions"}),
		object.union(asdf, {"tools": [{"name": "jq", "mise_name": "jq", "line": 1}]}),
	]},
	"1018: no platform": {
		"lockfiles": locks({"platforms": []}), "settings": checksums,
		"want": {[
			"ISSUE-1018", "mise.lock", 3,
			"`age` 1.3.2 is locked from `aqua:a/age` with no platform, so no download URL or checksum.",
		]},
	},
	"1018: a backend that downloads no binary": {
		"lockfiles": locks({"backend": "npm:age", "platforms": []}),
		"settings": checksums,
	},
	"1018: a platform with nothing to verify": {
		"lockfiles": platform({"url": "", "checksum": ""}), "settings": checksums,
		"want": {[
			"ISSUE-1018", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` with no download URL or checksum.",
		]},
	},
	"1019: an exempted one": {"local_configs": ["examples/mise.local.toml"]},
}

test_deny[name] if {
	some name, tc in cases
	found := lockfile.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfiles": object.get(tc, "lockfiles", locks({})),
		"tool_versions": object.get(tc, "tool_versions", []),
		"local_configs": object.get(tc, "local_configs", []),
		"config": object.union(settings, object.get(tc, "settings", {})),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
