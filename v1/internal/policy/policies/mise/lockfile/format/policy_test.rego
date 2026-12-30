package mise.lockfile.format_test

import data.mise.lockfile.format

config := {
	"path": "mise.toml", "local": false, "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

changed(changes) := [object.union(config, changes)]

cases := {
	"the minimum": {},
	"1008: an old format": {
		"settings": {"minimum_version": 6},
		"want": {["MISE-LOCKFILE-10", "mise.lock", 1, "The lockfile has format 5, older than the required format 6."]},
	},
	"an exempted config": {"configs": changed({"path": "examples/mise.toml"}), "settings": {"minimum_version": 6}},
	"lockfiles are off": {
		"configs": changed({"settings": [{"path": "mise.toml", "lockfile": false, "line": 5}]}),
		"settings": {"minimum_version": 6},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := format.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_formats": object.get(tc, "lockfile_formats", {"mise.lock": {"version": 5, "line": 1}}),
		"config": object.union(
			{
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
				"minimum_version": 5,
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
