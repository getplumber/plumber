package mise.lockfile.platforms_test

import data.mise.lockfile.platforms

linux := {"name": "linux-x64", "url": "u", "checksum": "c", "provenance": ["slsa"], "line": 7}

entry := {
	"name": "age", "version": "1.3.2", "backend": "aqua:a/age", "line": 3,
	"platforms": [linux], "unsupported_platforms": [],
}

age := {"name": "age", "os": [], "entry": "age 1"}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

locks(changes) := {"mise.lock": {"age 1": object.union(entry, changes)}}

on(selectors) := [object.union(config, {"tools": [object.union(age, {"os": selectors})]})]

required(names) := {"required": names}

cases := {
	"locked": {"settings": required(["linux-x64"])},
	"none required": {},
	"1007: one finding for every missing platform": {
		"settings": required(["linux-x64", "macos-arm64", "windows-x64"]),
		"want": {["MISE-LOCKFILE-9", "mise.lock", 3, "`age` 1.3.2 isn't locked for `macos-arm64` and `windows-x64`."]},
	},
	"1007: a tool that locks no download": {
		"lockfile_entries": locks({"platforms": []}),
		"settings": required(["linux-x64"]),
	},
	"1007: a platform the tool has no build for": {
		"lockfile_entries": locks({"unsupported_platforms": ["windows-x64"]}),
		"settings": required(["windows-x64"]),
	},
	"1007: a platform the tool isn't installed on": {
		"configs": on([{"name": "linux", "arch": ""}, {"name": "macos", "arch": "x64"}]),
		"settings": required(["linux-arm64", "macos-arm64", "windows-x64"]),
		"want": {["MISE-LOCKFILE-9", "mise.lock", 3, "`age` 1.3.2 isn't locked for `linux-arm64`."]},
	},
	"1007: unix is every system but Windows": {
		"configs": on([{"name": "unix", "arch": ""}]),
		"settings": required(["macos-arm64", "windows-x64"]),
		"want": {["MISE-LOCKFILE-9", "mise.lock", 3, "`age` 1.3.2 isn't locked for `macos-arm64`."]},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := platforms.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_entries": object.get(tc, "lockfile_entries", locks({})),
		"config": object.union(
			{
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
				"required": [],
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
