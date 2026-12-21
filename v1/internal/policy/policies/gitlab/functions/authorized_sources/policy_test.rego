package gitlab.functions.authorized_sources_test

import data.gitlab.functions.authorized_sources as policy

fn(ref) := {
	"ref": ref,
	"job": "build",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"resolved": true,
	"canonical": ref,
	"variable": false,
	"dot_segment": false,
}

project := {"group": "acme", "hosts": ["gitlab.com", "registry.gitlab.com"]}

trusting := {"trusted_functions": ["registry.example.com/trusted/*"], "trust_same_group_functions": true}

untrusting := object.union(trusting, {"trust_same_group_functions": false})

cases := {
	"an unresolved function, even under a trusted pattern": {
		"config": object.union(trusting, {"trusted_functions": ["*"]}),
		"project": project,
		"functions": [object.union(fn("!reference [.gone, func]"), {"resolved": false})],
		"want": {"!reference [.gone, func]"},
	},
	"a pattern matches": {
		"config": untrusting,
		"project": project,
		"functions": [fn("registry.example.com/trusted/greet:1")],
		"want": set(),
	},
	"the project's group, on its registry": {
		"config": trusting,
		"project": project,
		"functions": [fn("registry.gitlab.com/acme/tools/greet:1")],
		"want": set(),
	},
	"the project's group, on its web host": {
		"config": trusting,
		"project": project,
		"functions": [fn("gitlab.com/acme/tools@v1")],
		"want": set(),
	},
	"the project's group, same group off": {
		"config": untrusting,
		"project": project,
		"functions": [fn("registry.gitlab.com/acme/tools/greet:1")],
		"want": {"registry.gitlab.com/acme/tools/greet:1"},
	},
	"another group": {
		"config": trusting,
		"project": project,
		"functions": [fn("registry.gitlab.com/other/greet:1")],
		"want": {"registry.gitlab.com/other/greet:1"},
	},
	"another host": {
		"config": trusting,
		"project": project,
		"functions": [fn("registry.example.com/acme/greet:1")],
		"want": {"registry.example.com/acme/greet:1"},
	},
	"a variable": {
		"config": trusting,
		"project": project,
		"functions": [object.union(fn("$ci_registry/acme/greet:1"), {"variable": true})],
		"want": {"$ci_registry/acme/greet:1"},
	},
	"a dot segment, even under a trusted pattern": {
		"config": trusting,
		"project": project,
		"functions": [object.union(fn("registry.example.com/trusted/../x:1"), {"dot_segment": true})],
		"want": {"registry.example.com/trusted/../x:1"},
	},
	"offline, no group is trusted": {
		"config": trusting,
		"project": {"group": "", "hosts": []},
		"functions": [fn("registry.gitlab.com/acme/tools/greet:1")],
		"want": {"registry.gitlab.com/acme/tools/greet:1"},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": tc.config, "project": tc.project, "functions": tc.functions}
	{split(f.message, "`")[3] | some f in found} == tc.want
}

test_finding_fields if {
	other := fn("registry.gitlab.com/other/greet:1")
	found := policy.deny with input as {"config": untrusting, "project": project, "functions": [other]}
	found == {{
		"code": "ISSUE-415",
		"file": ".gitlab-ci.yml",
		"line": 3,
		"job": "build",
		"message": "Job `build` uses the function `registry.gitlab.com/other/greet:1` from an untrusted source.",
	}}
}

test_unresolved_message if {
	gone := object.union(fn("!reference [.gone, func]"), {"resolved": false})
	found := policy.deny with input as {"config": trusting, "project": project, "functions": [gone]}
	want := concat(" ", [
		"Job `build` runs a function `!reference [.gone, func]` that can't be resolved,",
		"so its source can't be checked.",
	])
	{f.message | some f in found} == {want}
}
