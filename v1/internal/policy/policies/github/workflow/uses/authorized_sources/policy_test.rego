package github.workflow.uses.authorized_sources_test

import data.github.workflow.uses.authorized_sources as policy

cases := {
	"nothing authorizes it": {"repository": "acme/a", "config": {}, "codes": {"ISSUE-713"}},
	"GitHub's own": {"repository": "actions/cache", "config": {"trust_github_official_actions": true}, "codes": set()},
	"GitHub's own, not trusted": {"repository": "actions/cache", "config": {}, "codes": {"ISSUE-713"}},
	"the same owner": {"repository": "me/tools", "config": {"trust_same_org_actions": true}, "codes": set()},
	"the same owner, not trusted": {"repository": "me/tools", "config": {}, "codes": {"ISSUE-713"}},
	"a pattern for the owner": {"repository": "acme/a", "config": {"trusted_github_actions": ["acme/*"]}, "codes": set()},
	"a pattern for another owner": {
		"repository": "acme/a", "config": {"trusted_github_actions": ["*"]},
		"codes": {"ISSUE-713"},
	},
	"enough stars": {"repository": "acme/a", "config": {"minimum_stars": 50}, "codes": set()},
	"too few stars": {"repository": "acme/a", "config": {"minimum_stars": 51}, "codes": {"ISSUE-713"}},
	"stars that aren't known": {"repository": "acme/b", "config": {"minimum_stars": 1}, "codes": {"ISSUE-713"}},
	"no repository": {"repository": "", "config": {}, "codes": set()},
	"the analyzed repository": {"repository": "me/app", "config": {}, "codes": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as input_of({"repository": tc.repository, "workflow": false}, tc.config)
	{f.code | some f in found} == tc.codes
}

test_stars_of_a_call if {
	found := policy.deny with input as input_of({"repository": "acme/a", "workflow": true}, {"minimum_stars": 50})
	count(found) == 1
}

test_finding if {
	found := policy.deny with input as input_of({"repository": "acme/a", "workflow": false}, {})
	found == {{
		"code": "ISSUE-713",
		"file": "ci.yml",
		"line": 5,
		"job": "build",
		"message": "Job `build` uses the action `acme/a@v1`, whose source isn't authorized.",
	}}
}

input_of(ref, config) := {
	"references": [object.union(ref, {
		"uses": $"{ref.repository}@v1", "file": "ci.yml", "line": 5, "job": "build",
		"owner": split(ref.repository, "/")[0],
	})],
	"repositories": {"acme/a": {"stargazerCount": 50}},
	"repository": "me/app",
	"config": object.union(
		{
			"trust_github_official_actions": false, "trust_same_org_actions": false,
			"minimum_stars": 0, "trusted_github_actions": [],
		},
		config,
	),
}
