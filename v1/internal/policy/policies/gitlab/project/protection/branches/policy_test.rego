package gitlab.project.protection.branches_test

import data.gitlab.project.protection.branches as policy

config := {
	"name_patterns": ["main", "release/*"],
	"default_must_be_protected": true,
	"allow_force_push": false,
	"code_owner_approval_required": false,
	"min_merge_access_level": 30,
	"min_push_access_level": 40,
}

rule(pattern, push, merge) := {
	"pattern": pattern,
	"allow_force_push": false,
	"code_owner_approval_required": false,
	"push_levels": push,
	"merge_levels": merge,
}

strict := rule("main", [40], [40])

unprotected(name) := {
	"code": "GL-PROJECT-PROTECTION-1", "file": "", "line": 0,
	"message": $"Branch `{name}` is not protected.",
}

merge_reason := "merge access level 20 is more permissive than the configured 30"

push_reason := "push access level 30 is more permissive than the configured 40"

reasons := $"force push is allowed, {merge_reason}, and {push_reason}"

non_compliant(name, reasons) := {
	"code": "GL-PROJECT-PROTECTION-2",
	"file": "",
	"line": 0,
	"message": $"Branch `{name}` has non-compliant protection settings: {reasons}.",
}

test_branches if {
	cases := [
		{"branches": ["main"], "rules": [], "want": {unprotected("main")}},
		{"branches": ["release/1", "feature/x"], "rules": [], "want": {unprotected("release/1")}},
		{"branches": [], "default": "main", "rules": [], "want": set()},
		{"branches": ["trunk"], "default": "trunk", "rules": [], "want": {unprotected("trunk")}},
		{
			"branches": ["trunk"], "default": "trunk", "rules": [],
			"config": {"default_must_be_protected": false}, "want": set(),
		},
		{"branches": ["main"], "rules": [strict], "want": set()},
		{"branches": ["release/a/b"], "rules": [strict, rule("release/**", [40], [40])], "want": set()},
		{
			"branches": ["main"], "rules": [object.union(strict, {"allow_force_push": true})],
			"want": {non_compliant("main", "force push is allowed")},
		},
		{
			"branches": ["main"], "rules": [object.union(strict, {"allow_force_push": true})],
			"config": {"allow_force_push": true}, "want": set(),
		},
		{
			"branches": ["main"], "rules": [strict, rule("**", [30], [40])],
			"want": {non_compliant("main", "push access level 30 is more permissive than the configured 40")},
		},
		{
			"branches": ["main"], "rules": [strict], "config": {"code_owner_approval_required": true},
			"want": {non_compliant("main", "code owner approval is not required")},
		},
		{
			"branches": ["main"], "config": {"code_owner_approval_required": true},
			"rules": [strict, object.union(rule("**", [40], [40]), {"code_owner_approval_required": true})],
			"want": set(),
		},
		{
			"branches": ["main"], "rules": [object.union(rule("main", [30], [0, 20]), {"allow_force_push": true})],
			"want": {non_compliant("main", reasons)},
		},
		{
			"branches": ["main"], "rules": [rule("main", [40], [30])], "config": {"min_merge_access_level": 0},
			"want": {non_compliant("main", "merge access level 30 is more permissive than the configured 0")},
		},
		{"branches": ["main"], "rules": [rule("main", [0], [0])], "want": set()},
		{
			"branches": ["main"], "rules": [strict],
			"config": {"name_patterns": null, "default_must_be_protected": false}, "want": set(),
		},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"branches": c.branches,
			"default_branch": object.get(c, "default", "main"),
			"rules": c.rules,
			"config": object.union(config, object.get(c, "config", {})),
		}
	}
}
