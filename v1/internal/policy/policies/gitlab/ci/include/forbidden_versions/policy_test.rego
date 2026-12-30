package gitlab.ci.include.forbidden_versions_test

import data.gitlab.ci.include.forbidden_versions as policy

include(version) := {
	"source": "/templates/build.yml", "kind": "project", "version": version, "latest": "",
	"project": "gitlab.com/acme/ci", "file": ".gitlab-ci.yml", "line": 3,
}

raised(version) := {
	"code": "GL-CI-INCLUDE-3",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"refs": ["gitlab.com/acme/ci"],
	"message": $"The include `/templates/build.yml` uses the forbidden version `{version}`.",
}

defaults := ["latest", "~latest", "main", "master", "HEAD"]

test_forbidden_versions if {
	cases := [
		{"version": "main", "patterns": defaults, "want": {raised("main")}},
		{"version": "~latest", "patterns": defaults, "want": {raised("~latest")}},
		{"version": "1.2.0", "patterns": defaults, "want": set()},
		{"version": "master", "patterns": ["{main,master}"], "want": {raised("master")}},
		{"version": "release-2024", "patterns": ["release-*"], "want": {raised("release-2024")}},
		{
			"version": "develop", "patterns": defaults, "branch": "develop", "default_branch": true,
			"want": {raised("develop")},
		},
		{"version": "develop", "patterns": defaults, "branch": "develop", "default_branch": false, "want": set()},
		{"version": "develop", "patterns": defaults, "branch": "", "default_branch": true, "want": set()},
		{"version": "develop", "patterns": [], "branch": "trunk", "default_branch": true, "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"includes": [include(c.version)],
			"default_branch": object.get(c, "branch", ""),
			"config": {
				"forbidden_versions": c.patterns,
				"default_branch_is_forbidden_version": object.get(c, "default_branch", true),
			},
		}
	}
}
