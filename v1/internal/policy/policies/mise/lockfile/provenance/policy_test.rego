package mise.lockfile.provenance_test

import data.mise.lockfile.provenance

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
	"trusted, and required": {"settings": {"required": ["*"]}},
	"1005: kinds that aren't trusted": {
		"lockfile_entries": platform({"provenance": ["gpg", "minisign", "slsa"]}),
		"want": {[
			"MISE-LOCKFILE-7", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` with an untrusted provenance: `gpg` and `minisign`.",
		]},
	},
	"1006: no provenance": {
		"lockfile_entries": platform({"provenance": []}), "settings": {"required": ["aqua:*"]},
		"want": {[
			"MISE-LOCKFILE-8", "mise.lock", 7,
			"`age` 1.3.2 is locked for `linux-x64` from `aqua:a/age` without provenance.",
		]},
	},
	"1006: another backend": {"lockfile_entries": platform({"provenance": []}), "settings": {"required": ["github:*"]}},
}

test_deny[name] if {
	some name, tc in cases
	found := provenance.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_entries": object.get(tc, "lockfile_entries", locks({})),
		"config": object.union(
			{
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
				"required": [], "trusted": ["slsa", "cosign"],
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
