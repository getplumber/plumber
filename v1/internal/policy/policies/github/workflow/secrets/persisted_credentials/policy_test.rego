package github.workflow.secrets.persisted_credentials_test

import data.github.workflow.secrets.persisted_credentials as policy

checkouts := {
	"by default": {"codes": {"ISSUE-307"}},
	"on": {"persist": "True", "codes": {"ISSUE-307"}},
	"off": {"persist": "false", "codes": set()},
	"empty": {"persist": "", "codes": set()},
	"an expression": {"persist": "${{ inputs.keep }}", "codes": {"ISSUE-307"}},
	"version 1, which keeps nothing": {"ref": "v1.2.0", "codes": set()},
	"version 10": {"ref": "v10", "codes": {"ISSUE-307"}},
}

test_checkout[name] if {
	some name, tc in checkouts
	found := policy.deny with input as {"checkouts": [checkout(object.union({"later": []}, tc))], "uploads": []}
	{f.code | some f in found} == tc.codes
}

uploads := {
	"the workspace": {"codes": {"ISSUE-310"}},
	"with no hidden files": {"hidden": "false", "codes": {"ISSUE-307"}},
	"with no hidden files, version 3.1": {"hidden": "false", "upload_ref": "v3.1", "codes": {"ISSUE-310"}},
	"with no hidden files, version 3": {"hidden": "false", "upload_ref": "v3", "codes": {"ISSUE-307"}},
	"with no hidden files, version 3.2": {"hidden": "false", "upload_ref": "v3.2.1", "codes": {"ISSUE-307"}},
	"with hidden files, version 3.2": {"upload_ref": "v3.2.1", "codes": {"ISSUE-310"}},
	"after checkout 5": {"ref": "v5.0.1", "codes": {"ISSUE-310"}},
	"after checkout 6": {"ref": "v6", "codes": {"ISSUE-307"}},
	"after checkout 10": {"ref": "v10.1.0", "codes": {"ISSUE-307"}},
	"after a checkout pinned by commit": {"ref": "de0fac2e4500dabe0009e67214ff5f5447ce83dd", "codes": {"ISSUE-310"}},
	"with no hidden files, version 4.3": {"hidden": "false", "upload_ref": "v4.3.6", "codes": {"ISSUE-310"}},
	"with no hidden files, version 4.4": {"hidden": "false", "upload_ref": "v4.4.0", "codes": {"ISSUE-307"}},
	"before the checkout": {"later": [], "codes": {"ISSUE-307"}},
	"off, with an upload": {"persist": "false", "codes": set()},
}

test_upload[name] if {
	some name, tc in uploads
	found := policy.deny with input as document(tc)
	{f.code | some f in found} == tc.codes
}

paths := {
	"": {
		"ISSUE-310": {
			[""], ["**"], ["**/*"], ["*"], ["*/**"], [".*"], [".git"], [".git/config"], ["lib/.git"], ["lib/.git/config"],
			["dist", ".git"], ["", "!vendor/.git"], ["", "!.git/lfs"], ["!.git", ""], ["dist", "!.git", "**"],
		},
		"ISSUE-307": {
			["dist"], ["dist/**"], [".gitignore"], [".github/workflows"], ["build/.gitkeep"], [],
			["", "!.git"], ["", "!.git/*"], ["**", "!.git/**"], ["", "!**/.git"], ["", "!**/.git/**"],
			["", "!.git/config"], ["", "!**/.git/*"], ["", "!**/.git/config"], ["", "!.*"], [".git", "!**"],
			["", "dist", "!.git"],
		},
	},
	"a/b": {
		"ISSUE-310": {
			[""], ["a"], ["a/**"], ["a/b"], ["a/b/*"], ["a/b/**/*"], ["a/b/.*"],
			["", "!.git"], ["", "!.*"], ["", "!a/bc"], ["!a", ""],
		},
		"ISSUE-307": {
			["a/bc"], ["a/.*"], ["a/b/dist"], ["c"], ["", "!a/b/.git"], ["", "!a/b/.git/*"], ["", "!**/.git/**"],
			["", "!a"], ["", "!a/b/**"], ["", "!a/b/.*"],
		},
	},
}

test_path[name] if {
	some directory, expected in paths
	some result, groups in expected
	some lines in groups
	name := $"{result}: {lines} in '{directory}'"
	found := policy.deny with input as document({"directory": directory, "patterns": lines})
	{f.code | some f in found} == {result}
}

test_shared_step if {
	found := policy.deny with input as {
		"checkouts": [checkout({"job": "a", "later": [0]}), checkout({"job": "b", "later": []})],
		"uploads": [upload({})],
	}
	{[f.job, f.code] | some f in found} == {["a", "ISSUE-310"], ["b", "ISSUE-307"]}
}

test_leak if {
	found := policy.deny with input as {
		"checkouts": [checkout({"later": [0, 1]}), checkout({"later": []})],
		"uploads": [upload({"line": 9}), upload({"line": 8})],
	}
	found == {{
		"code": "ISSUE-310",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"message": concat("", [
			"`actions/checkout@v4` keeps the job's token in `.git`, and `actions/upload-artifact@v4` at ci.yml:8 ",
			"uploads it with the path `.`, so whoever downloads the artifact can read the token.",
		]),
	}}
}

test_latent if {
	found := policy.deny with input as {"checkouts": [checkout({"later": []})], "uploads": []}
	found == {{
		"code": "ISSUE-307",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"message": concat("", [
			"`actions/checkout@v4` keeps the job's token on the runner, where every later step can read it. ",
			"Set `persist-credentials: false`.",
		]),
	}}
}

document(tc) := {
	"checkouts": [checkout(object.union({"later": [0]}, tc))],
	"uploads": [upload(tc)],
}

checkout(tc) := {
	"file": "ci.yml",
	"line": 5,
	"job": object.get(tc, "job", "build"),
	"uses": "actions/checkout@v4",
	"ref": object.get(tc, "ref", "v4"),
	"persist_credentials": object.get(tc, "persist", "true"),
	"directory": object.get(tc, "directory", ""),
	"later": tc.later,
}

upload(tc) := {
	"file": "ci.yml",
	"line": object.get(tc, "line", 8),
	"uses": "actions/upload-artifact@v4",
	"ref": object.get(tc, "upload_ref", "v4"),
	"hidden_files": object.get(tc, "hidden", "true"),
	"patterns": [pattern(p) | some p in object.get(tc, "patterns", [""])],
}

pattern(p) := {
	"text": max({p, "."}),
	"path": trim_prefix(p, "!"),
	"exclude": startswith(p, "!"),
}
