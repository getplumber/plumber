package mise.config.required_test

import data.mise.config.required as policy

missing := {{
	"code": "MISE-CONFIG-1",
	"file": "",
	"line": 0,
	"message": concat("", [
		"The repository has no mise config (`mise.toml`), ",
		"so the tools CI uses aren't declared or locked with mise.",
	]),
}}

cases := {
	"no config": {"configs": [], "exempt": [], "want": missing},
	"a config": {"configs": ["mise.toml"], "exempt": [], "want": set()},
	"every config exempted": {"configs": ["examples/a/mise.toml"], "exempt": ["docs/*", "examples/**"], "want": missing},
	"a config outside the exempted paths": {
		"configs": ["examples/mise.toml", "mise.toml"],
		"exempt": ["examples/**"],
		"want": set(),
	},
	"a star stays in one folder": {"configs": ["examples/a/mise.toml"], "exempt": ["examples/*"], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	policy.deny == tc.want with input as {"configs": tc.configs, "config": {"exempt_paths": tc.exempt}}
}
