package mise.versions.forbidden_versions_test

import data.mise.versions.forbidden_versions

cases := {
	"allowed": {"request": "24"},
	"1011: once, however many patterns match": {
		"request": "lts/iron",
		"want": {["MISE-VERSIONS-1", "mise.toml", 2, "Tool `node` asks for the forbidden version `lts/iron`."]},
	},
	"1012: a template isn't compared with the patterns": {
		"request": "lts/{{ env.LTS }}",
		"want": {[
			"MISE-VERSIONS-2", "mise.toml", 2,
			"The version of tool `node` can't be read: the version is a template, which only mise can resolve.",
		]},
	},
	"an exempted tool": {"name": "jq", "request": "latest"},
	"an exempted config": {"path": "examples/mise.toml", "request": "latest"},
}

test_deny[name] if {
	some name, tc in cases
	tool := {"name": object.get(tc, "name", "node"), "request": tc.request, "unquoted": false, "line": 2}
	found := forbidden_versions.deny with input as {
		"configs": [{"path": object.get(tc, "path", "mise.toml"), "tools": [tool]}],
		"config": {
			"versions": ["latest", "lts/*", "lts*"],
			"exempt_packages": ["jq"],
			"exempt_paths": ["examples/**"],
		},
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
