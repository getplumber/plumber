package gitlab.ci.include.authorized_components_test

import data.gitlab.ci.include.authorized_components as policy

component(source) := {
	"source": source, "canonical": lower(source), "variable": false, "dot_segment": false,
	"file": ".gitlab-ci.yml", "line": 2,
}

raised(source) := {
	"code": "GL-CI-INCLUDE-8",
	"file": ".gitlab-ci.yml",
	"line": 2,
	"message": $"The component `{source}` comes from an untrusted source.",
}

all_on := {
	"trusted_components": ["gitlab.com/getplumber/*"],
	"trust_same_group_components": true,
	"trust_same_instance_components": true,
	"trust_gitlab_official_components": true,
}

all_off := {
	"trusted_components": [],
	"trust_same_group_components": false,
	"trust_same_instance_components": false,
	"trust_gitlab_official_components": false,
}

test_authorized_sources if {
	cases := [
		{"c": component("gitlab.com/getplumber/scan"), "config": all_on, "want": set()},
		{"c": component("gitlab.com/Evil/scan"), "config": all_on, "want": {raised("gitlab.com/Evil/scan")}},
		{"c": component("gitlab.com/components/sast"), "config": all_on, "want": set()},
		{"c": component("gitlab.com/gitlab-org/sast"), "config": all_off, "want": {raised("gitlab.com/gitlab-org/sast")}},
		{"c": component("git.acme.io/other/scan"), "config": all_on, "want": set()},
		{
			"c": component("git.acme.io/acme/scan"),
			"config": object.union(all_off, {"trust_same_group_components": true}),
			"want": set(),
		},
		{
			"c": component("git.acme.io/other/scan"),
			"config": object.union(all_off, {"trust_same_group_components": true}),
			"want": {raised("git.acme.io/other/scan")},
		},
		{
			"c": component("git.acme.io/acme/scan"),
			"config": all_on,
			"host": "",
			"want": {raised("git.acme.io/acme/scan")},
		},
		{
			"c": object.union(component("gitlab.com/getplumber/../evil/scan"), {"dot_segment": true}),
			"config": all_on,
			"want": {raised("gitlab.com/getplumber/../evil/scan")},
		},
		{
			"c": component("gitlab.com/someone/scan"),
			"config": all_on,
			"host": "gitlab.com",
			"want": {raised("gitlab.com/someone/scan")},
		},
		{"c": component("gitlab.com/acme/scan"), "config": all_on, "host": "gitlab.com", "want": set()},
		{
			"c": object.union(component("git.acme.io/acme/$SUB/run"), {"variable": true}),
			"config": all_on,
			"want": {raised("git.acme.io/acme/$SUB/run")},
		},
		{"c": component(""), "config": all_off, "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"components": [c.c],
			"host": object.get(c, "host", "git.acme.io"),
			"group": "acme",
			"config": c.config,
		}
	}
}
