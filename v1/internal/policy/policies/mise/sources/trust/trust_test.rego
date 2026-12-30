package mise.sources.trust_test

import data.mise.sources.trust

config(tool) := {"path": "mise.toml", "tools": [tool], "lockfile": {"path": "mise.lock"}}

given(tool, trusted) := {
	"configs": [config(tool), object.union(config(tool), {"path": "examples/mise.toml"})],
	"lockfile_sources": {"mise.lock": {"entries": {"age 1": {"backends": [{"name": "aqua:a/age"}, {"name": "x:y"}]}}}},
	"config": {"trusted_tools": trusted, "exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
}

age := {"name": "age", "entry": "age 1"}

cases := {
	"every name is trusted": {"tool": age, "trusted": ["AQUA:*", "x:*"], "want": {["mise.lock", "age 1"]}},
	"one name isn't": {"tool": age, "trusted": ["aqua:*"], "want": set()},
	"no name": {"tool": {"name": "age", "entry": ""}, "trusted": ["*"], "want": set()},
	"an exempted tool": {"tool": {"name": "jq", "entry": "age 1"}, "trusted": ["*"], "want": set()},
	"the tools check is off": {"tool": age, "trusted": null, "want": {["mise.lock", "age 1"]}},
	"off, and an exempted tool": {"tool": {"name": "jq", "entry": "age 1"}, "trusted": null, "want": set()},
}

test_entries[name] if {
	some name, tc in cases
	got := trust.entries with input as given(tc.tool, tc.trusted)
	want := tc.want
	got == want
}

test_full_names if {
	got := trust.full_names("mise.lock", {"name": "core:age", "entry": "age 1"}) with input as given(age, [])
	got == {"core:age", "aqua:a/age", "x:y"}
}
