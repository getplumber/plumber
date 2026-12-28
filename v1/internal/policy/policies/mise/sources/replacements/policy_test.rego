package mise.sources.replacements_test

import data.mise.sources.replacements

evil := "https://evil.example/a"

replaced := [
	{"from": "https://github.com/", "to": "https://mirror.acme.io/gh", "line": 7},
	{"from": "https://nodejs.org/", "to": evil, "line": 8},
]

cases := {
	"1015: a replacement that isn't trusted": {
		"path": "mise.toml",
		"want": {[
			"MISE-SOURCES-3", "mise.toml", 8,
			$"Downloads from `https://nodejs.org/` are sent to `{evil}`, which isn't a trusted replacement.",
		]},
	},
	"1015: an exempted config": {"path": "examples/mise.toml"},
}

test_deny[name] if {
	some name, tc in cases
	found := replacements.deny with input as {
		"configs": [{"path": tc.path, "url_replacements": replaced}],
		"config": {"trusted": ["https://mirror.acme.io/*"], "exempt_paths": ["examples/**"]},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
