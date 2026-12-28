package mise.tools_test

import data.mise.tools

cases := {
	"kept": {"path": "mise.toml", "tool": "age", "want": {["mise.toml", "age"]}},
	"an exempted tool": {"path": "mise.toml", "tool": "jq", "want": set()},
	"an exempted config": {"path": "examples/mise.toml", "tool": "age", "want": set()},
}

test_judged[name] if {
	some name, tc in cases
	found := tools.judged with input as {
		"configs": [{"path": tc.path, "tools": [{"name": tc.tool}]}],
		"config": {"exempt_packages": ["jq"], "exempt_paths": ["examples/**"]},
	}
	got := {[config.path, tool.name] | some [config, tool] in found}
	want := tc.want
	got == want
}
