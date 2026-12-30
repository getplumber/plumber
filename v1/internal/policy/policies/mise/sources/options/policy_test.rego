package mise.sources.options_test

import data.mise.sources.options

trusted_tools := ["core:*", "aqua:FiloSottile/*"]

backend := {"name": "aqua:filosottile/age", "options": [], "line": 4}

age := {"name": "age", "entry": "age 1", "line": 2, "options": []}

config := {
	"path": "mise.toml", "local": false, "tools": [age], "settings": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

changed(tool, changes) := [object.union_n([config, {"tools": [object.union(age, tool)]}, changes])]

evil := "https://evil.example/a"

sets(options) := changed({"options": [{"path": path, "urls": urls, "line": 3} | some [path, urls] in options]}, {})

option(name, url) := [
	"MISE-SOURCES-4", "mise.toml", 3,
	$"Tool `age` sets `{name}` to `{url}`, which isn't a trusted option.",
]

cases := {
	"no option": {},
	"1016: options that don't choose a source": {"configs": sets([
		[["exe"], ["age"]],
		[["checksum_url"], [evil]],
		[["platforms_linux_x64_checksum_url"], [evil]],
		[["platforms", "linux-x64", "exe"], ["age"]],
		[["install_env", "CFLAGS"], ["-O2"]],
		[["vars", "url"], [evil]],
	])},
	"1016: a trusted URL": {"configs": sets([[["api_url"], ["https://ghe.acme.io/api"]]])},
	"1016: every way to write a source": {
		"configs": sets([
			[["url"], [evil]],
			[["indexes", "url"], [evil]],
			[["platforms", "linux-x64", "endpoint"], [evil]],
			[["platforms.macos-arm64", "url"], [evil]],
			[["platforms_linux_x64_url"], [evil]],
			[["install_env", "PIP_INDEX_URL"], ["https://ghe.acme.io/a", evil]],
			[["install_env", "npm_config_@acme:registry"], [evil]],
		]),
		"want": {option(name, evil) | some name in {
			"url", "indexes.url", "platforms.linux-x64.endpoint", "platforms.macos-arm64.url",
			"platforms_linux_x64_url", "install_env.PIP_INDEX_URL", "install_env.npm_config_@acme:registry",
		}},
	},
	"1016: the end of a proxy list": {
		"configs": sets([[["install_env", "GOPROXY"], ["https://ghe.acme.io/go", "direct"]]]),
	},
	"1016: no proxy": {
		"configs": sets([[["install_env", "GOPROXY"], ["direct"]]]),
		"want": {option("install_env.GOPROXY", "direct")},
	},
	"1016: an option the lockfile adds": {
		"backends": [object.union(backend, {"options": [{"path": ["api_url"], "urls": [evil], "line": 4}]})],
		"want": {[
			"MISE-SOURCES-4", "mise.lock", 4,
			$"`aqua:filosottile/age` is locked with `api_url` set to `{evil}`, which isn't a trusted option.",
		]},
	},
	"1016: the tools check reports the tool": {
		"configs": sets([[["url"], [evil]]]),
		"backends": [object.union(backend, {"name": "github:cli/cli"})],
	},
	"1016: the tools check is off": {
		"configs": sets([[["url"], [evil]]]), "backends": [object.union(backend, {"name": "github:cli/cli"})],
		"settings": {"trusted_tools": null},
		"want": {option("url", evil)},
	},
}

test_deny[name] if {
	some name, tc in cases
	entry := {"backends": object.get(tc, "backends", [backend]), "downloads": object.get(tc, "downloads", [])}
	locked := {"entries": {"age 1": entry}, "conda_packages": object.get(tc, "conda", [])}
	found := options.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfile_sources": object.get(tc, "lockfile_sources", {"mise.lock": locked}),
		"config": object.union(
			{
				"trusted_tools": trusted_tools, "trusted": ["https://ghe.acme.io/*"],
				"exempt_packages": ["jq"], "exempt_paths": ["examples/**"],
			},
			object.get(tc, "settings", {}),
		),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
