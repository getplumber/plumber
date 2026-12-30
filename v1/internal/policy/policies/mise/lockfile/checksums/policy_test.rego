package mise.lockfile.checksums_test

import data.mise.lockfile.checksums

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

platform(changes) := locks({"platforms": [object.union(linux, changes)]})

cases := {
	"a checksum": {},
	"1004: no checksum": {
		"lockfile_entries": platform({"checksum": ""}),
		"want": {["MISE-LOCKFILE-5", "mise.lock", 7, "`age` 1.3.2 is locked for `linux-x64` without a checksum."]},
	},
	"1018: no platform": {
		"lockfile_entries": locks({"platforms": []}),
		"want": {[
			"MISE-LOCKFILE-6", "mise.lock", 3,
			"`age` 1.3.2 is locked from `aqua:a/age` with no platform, so no download URL or checksum.",
		]},
	},
	"1018: a backend that downloads no binary": {
		"lockfile_entries": locks({"backend": "npm:age", "platforms": []}),
	},
	"1018: a platform with nothing to verify": {
		"lockfile_entries": platform({"url": "", "checksum": ""}),
		"want": {[
			"MISE-LOCKFILE-6", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` with no download URL or checksum.",
		]},
	},
}

installs := {
	"no checksum": {"lockfile_entries": platform({"checksum": ""}), "want": ["linux-x64"]},
	"no platform": {"lockfile_entries": locks({"platforms": []}), "want": []},
	"nothing to verify": {"lockfile_entries": platform({"url": "", "checksum": ""}), "want": ["linux-x64"]},
}

test_installs[name] if {
	some name, tc in installs
	found := checksums.deny with input as {
		"configs": [object.union(config, {"project": "app", "environment": ""})], "lockfile_entries": tc.lockfile_entries,
		"config": {"exempt_packages": [], "exempt_paths": []},
	}
	want := [{"tool": "age", "source": "aqua:a/age", "project": "app", "platforms": tc.want}]
	[f.installs | some f in found] == [want]
}

test_deny[name] if {
	some name, tc in cases
	found := checksums.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_entries": object.get(tc, "lockfile_entries", locks({})),
		"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
