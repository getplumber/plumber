package gitlab.ci.include.outdated_test

import data.gitlab.ci.include.outdated as policy

include(version, latest) := object.union(older(version, latest), {"older": false})

older(version, latest) := {
	"source": "gitlab.com/c/scan/scan", "kind": "component", "version": version, "latest": latest,
	"file": ".gitlab-ci.yml", "line": 3, "older": true,
}

raised(version, latest) := {
	"code": "GL-CI-INCLUDE-2",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"message": $"The include `gitlab.com/c/scan/scan` uses version `{version}` while the latest is `{latest}`.",
}

test_outdated if {
	cases := [
		{"includes": [older("1.0.0", "1.2.0")], "want": {raised("1.0.0", "1.2.0")}},
		{"includes": [older("v1.0", "v1.2.0")], "want": {raised("v1.0", "v1.2.0")}},
		{"includes": [older("1.0.0-rc1", "1.0.0")], "want": {raised("1.0.0-rc1", "1.0.0")}},
		{"includes": [include("1.2.0", "1.2.0")], "want": set()},
		{"includes": [include("1.0.0", "")], "want": set()},
		{"includes": [older("main", "1.2.0")], "want": set()},
		{"includes": [older("1", "1.2.0")], "want": set()},
		{"includes": [older("1.2", "1.2.4")], "want": set()},
		{"includes": [older("1.1", "1.2.4")], "want": {raised("1.1", "1.2.4")}},
		{"includes": [include("2", "1.2.4")], "want": set()},
		{"includes": [older("1.0.0", "1.2.0")], "forbidden": ["1.0.*"], "want": set()},
		{"includes": [], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"includes": c.includes,
			"config": {"forbidden_versions": object.get(c, "forbidden", [])},
		}
	}
}
