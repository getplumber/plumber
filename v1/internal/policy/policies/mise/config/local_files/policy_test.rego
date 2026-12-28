package mise.config.local_files_test

import data.mise.config.local_files

cases := {
	"none": {"files": []},
	"1019: committed": {
		"files": ["mise.local.toml"],
		"want": {[
			"MISE-CONFIG-2", "mise.local.toml", 0,
			"`mise.local.toml` is a mise local config, and it's committed: every clone and CI run loads it.",
		]},
	},
	"1019: an exempted one": {"files": ["examples/mise.local.toml"]},
}

test_deny[name] if {
	some name, tc in cases
	found := local_files.deny with input as {"local_configs": tc.files, "config": {"exempt_paths": ["examples/**"]}}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
