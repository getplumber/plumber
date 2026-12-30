package mise.sources.registries_test

import data.mise.sources.registries

trusted_tools := ["core:*", "aqua:FiloSottile/*"]

backend := {"name": "aqua:filosottile/age", "options": [], "line": 4}

age := {"name": "age", "entry": "age 1", "line": 2, "options": []}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

evil := "https://evil.example/a"

downloads(url, api) := [{"name": "age", "platform": "linux-x64", "url": url, "url_api": api, "line": 5}]

locked(url) := {[
	"MISE-SOURCES-2", "mise.lock", 5,
	$"`age` is locked for `linux-x64` from `{url}`, which isn't a trusted registry.",
]}

trusted_url := "https://github.com/FiloSottile/age/a.tgz"

cases := {
	"no download": {},
	"1014: a registry that isn't trusted": {
		"downloads": downloads(evil, ""), "want": locked(evil),
	},
	"1014: GitHub's API of the same repository": {
		"downloads": downloads(trusted_url, "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
	},
	"1014: GitHub's API of another repository": {
		"downloads": downloads(trusted_url, "https://api.github.com/repos/evil/age/releases/assets/1"),
		"want": locked("https://api.github.com/repos/evil/age/releases/assets/1"),
	},
	"1014: a trusted API beside a URL that isn't": {
		"downloads": downloads(evil, "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
		"want": locked(evil),
	},
	"1014: an API with no URL": {
		"downloads": downloads("", "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
		"want": locked("https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
	},
	"1014: the API of the same host": {
		"downloads": downloads("https://ghe.acme.io/a/b", "https://ghe.acme.io/api/v3/repos/a/b/1"),
		"settings": {"trusted": ["https://ghe.acme.io/a/*"]},
	},
	"1014: an API elsewhere": {
		"downloads": downloads(trusted_url, "https://evil.example/api/1"),
		"want": locked("https://evil.example/api/1"),
	},
	"1014: a conda package": {
		"conda": downloads(evil, ""), "want": locked(evil),
	},
	"1014: the tools check reports the tool": {
		"backends": [object.union(backend, {"name": "github:cli/cli"})],
		"downloads": downloads(evil, ""),
	},
	"1014: the tools check is off": {
		"backends": [object.union(backend, {"name": "github:cli/cli"})], "downloads": downloads(evil, ""),
		"settings": {"trusted_tools": null},
		"want": locked(evil),
	},
}

test_deny[name] if {
	some name, tc in cases
	entry := {"backends": object.get(tc, "backends", [backend]), "downloads": object.get(tc, "downloads", [])}
	locked := {"entries": {"age 1": entry}, "conda_packages": object.get(tc, "conda", [])}
	found := registries.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_sources": object.get(tc, "lockfile_sources", {"mise.lock": locked}),
		"config": object.union(
			{
				"trusted_tools": trusted_tools, "trusted": ["https://github.com/FiloSottile/*"],
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
