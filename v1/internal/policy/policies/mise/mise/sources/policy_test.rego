package mise.mise.sources_test

import data.mise.mise.sources

settings := {
	"lockfile": true,
	"trusted_tools": ["core:*", "aqua:FiloSottile/*"],
	"trusted_registries": null,
	"trusted_replacement": ["https://mirror.acme.io/*"],
	"trusted_options": ["https://ghe.acme.io/*"],
	"exempt_packages": ["jq"],
	"exempt_paths": ["examples/**"],
}

github := {"trusted_registries": ["https://github.com/FiloSottile/*"]}

backend := {"name": "aqua:filosottile/age", "options": [], "line": 4}

age := {"name": "age", "entry": "age 1", "line": 2, "options": []}

unlocked := {"entry": ""}

config := {
	"path": "mise.toml", "tools": [age], "settings": [], "url_replacements": [],
	"lockfile": {"path": "mise.lock", "known": true},
}

off := {"settings": [{"path": "mise.toml", "lockfile": false, "line": 1}]}

unknown := {"lockfile": {"known": false}}

changed(tool, changes) := [object.union_n([config, {"tools": [object.union(age, tool)]}, changes])]

evil := "https://evil.example/a"

options(options) := changed({"options": [{"path": path, "urls": urls, "line": 3} | some [path, urls] in options]}, {})

option(name, url) := [
	"ISSUE-1016", "mise.toml", 3,
	$"Tool `age` sets `{name}` to `{url}`, which isn't a trusted option.",
]

downloads(url, api) := [{"name": "age", "platform": "linux-x64", "url": url, "url_api": api, "line": 5}]

locked(url) := {[
	"ISSUE-1014", "mise.lock", 5,
	$"`age` is locked for `linux-x64` from `{url}`, which isn't a trusted registry.",
]}

untrusted(tool, name) := ["ISSUE-1013", "mise.toml", 2, $"Tool `{tool}` is `{name}`, which isn't a trusted tool."]

no_entry := {[
	"ISSUE-1013", "mise.toml", 2,
	"Tool `age` can't be traced to a backend: no entry in `mise.lock` records it.",
]}

trusted_url := "https://github.com/FiloSottile/age/a.tgz"

replaced := {"url_replacements": [
	{"from": "https://github.com/", "to": "https://mirror.acme.io/gh", "line": 7},
	{"from": "https://nodejs.org/", "to": evil, "line": 8},
]}

cases := {
	"trusted, whatever the case": {},
	"1013: not trusted, and nothing else is said of it": {
		"configs": options([[["url"], [evil]]]),
		"backends": [object.union(backend, {"name": "github:cli/cli"})],
		"downloads": downloads(evil, ""),
		"settings": github,
		"want": {untrusted("age", "github:cli/cli")},
	},
	"1013: the lockfile moves a trusted key to another backend": {
		"configs": changed({"name": "core:age"}, {}), "backends": [{"name": "x:y", "options": [], "line": 4}],
		"want": {untrusted("core:age", "x:y")},
	},
	"1013: one entry of several isn't trusted": {
		"backends": [backend, {"name": "x:y", "options": [], "line": 9}],
		"want": {untrusted("age", "x:y")},
	},
	"1013: a key that names its backend needs no entry": {
		"configs": changed({"name": "x:y", "entry": ""}, {}),
		"want": {untrusted("x:y", "x:y")},
	},
	"1013: an exempted tool": {"configs": changed({"name": "jq", "entry": ""}, off)},
	"1013: an exempted config": {"configs": changed(unlocked, object.union(off, {"path": "examples/mise.toml"}))},
	"1013: the lockfile check reports the missing entry": {"configs": changed(unlocked, {})},
	"1013: the lockfile check is off": {
		"configs": changed(unlocked, {}), "settings": {"lockfile": false}, "want": no_entry,
	},
	"1013: the lockfile check doesn't judge a local config": {
		"configs": changed(unlocked, {}), "local": ["mise.toml"], "want": no_entry,
	},
	"1013: lockfiles are off": {"configs": changed(unlocked, off), "want": no_entry},
	"1013: an entry with no backend": {
		"backends": [],
		"want": {[
			"ISSUE-1013", "mise.toml", 2,
			"Tool `age` can't be traced to a backend: its entry in `mise.lock` records none.",
		]},
	},
	"1013: the run lists the lockfile as unread": {"configs": changed(unlocked, unknown), "unread": ["mise.lock"]},
	"1013: the run lists a config that may move the lockfile": {
		"configs": changed(unlocked, unknown), "unread": [".mise.toml"],
	},
	"1013: an exempted config may move the lockfile, and nothing says it": {
		"configs": changed(unlocked, unknown), "unread": ["examples/mise.toml"],
		"want": no_entry,
	},
	"1014: the setting is absent": {"downloads": downloads(evil, "")},
	"1014: a registry that isn't trusted": {
		"downloads": downloads(evil, ""), "settings": github, "want": locked(evil),
	},
	"1014: GitHub's API of the same repository": {
		"downloads": downloads(trusted_url, "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
		"settings": github,
	},
	"1014: GitHub's API of another repository": {
		"downloads": downloads(trusted_url, "https://api.github.com/repos/evil/age/releases/assets/1"),
		"settings": github,
		"want": locked("https://api.github.com/repos/evil/age/releases/assets/1"),
	},
	"1014: a trusted API beside a URL that isn't": {
		"downloads": downloads(evil, "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
		"settings": github,
		"want": locked(evil),
	},
	"1014: an API with no URL": {
		"downloads": downloads("", "https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
		"settings": github,
		"want": locked("https://api.github.com/repos/FiloSottile/age/releases/assets/1"),
	},
	"1014: the API of the same host": {
		"downloads": downloads("https://ghe.acme.io/a/b", "https://ghe.acme.io/api/v3/repos/a/b/1"),
		"settings": {"trusted_registries": ["https://ghe.acme.io/a/*"]},
	},
	"1014: an API elsewhere": {
		"downloads": downloads(trusted_url, "https://evil.example/api/1"), "settings": github,
		"want": locked("https://evil.example/api/1"),
	},
	"1014: a conda package": {
		"conda": downloads(evil, ""), "settings": github, "want": locked(evil),
	},
	"1015: a replacement that isn't trusted": {
		"configs": changed({}, replaced),
		"want": {[
			"ISSUE-1015", "mise.toml", 8,
			$"Downloads from `https://nodejs.org/` are sent to `{evil}`, which isn't a trusted replacement.",
		]},
	},
	"1016: options that don't choose a source": {"configs": options([
		[["exe"], ["age"]],
		[["checksum_url"], [evil]],
		[["platforms_linux_x64_checksum_url"], [evil]],
		[["platforms", "linux-x64", "exe"], ["age"]],
		[["install_env", "CFLAGS"], ["-O2"]],
		[["vars", "url"], [evil]],
	])},
	"1016: a trusted URL": {"configs": options([[["api_url"], ["https://ghe.acme.io/api"]]])},
	"1016: every way to write a source": {
		"configs": options([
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
		"configs": options([[["install_env", "GOPROXY"], ["https://ghe.acme.io/go", "direct"]]]),
	},
	"1016: no proxy": {
		"configs": options([[["install_env", "GOPROXY"], ["direct"]]]),
		"want": {option("install_env.GOPROXY", "direct")},
	},
	"1016: an option the lockfile adds": {
		"backends": [object.union(backend, {"options": [{"path": ["api_url"], "urls": [evil], "line": 4}]})],
		"want": {[
			"ISSUE-1016", "mise.lock", 4,
			$"`aqua:filosottile/age` is locked with `api_url` set to `{evil}`, which isn't a trusted option.",
		]},
	},
}

test_deny[name] if {
	some name, tc in cases
	entry := {"backends": object.get(tc, "backends", [backend]), "downloads": object.get(tc, "downloads", [])}
	found := sources.deny with input as {
		"configs": object.get(tc, "configs", [config]),
		"lockfiles": {"mise.lock": {"entries": {"age 1": entry}, "conda_packages": object.get(tc, "conda", [])}},
		"local_configs": object.get(tc, "local", []),
		"unread": object.get(tc, "unread", []),
		"config": object.union(settings, object.get(tc, "settings", {})),
	}
	got := {[f.code, f.file, f.line, f.message] | some f in found}
	want := object.get(tc, "want", set())
	got == want
}
