package github.repository.protection.branches_test

import data.github.repository.protection.branches as policy

config := {
	"name_patterns": ["main", "release/*"],
	"default_must_be_protected": true,
	"allow_force_push": false,
	"code_owner_approval_required": false,
}

classic(force, owners) := {"allowsForcePushes": force, "requiresCodeOwnerReviews": owners}

rule(type) := {"type": type, "parameters": {"requireCodeOwnerReview": false}}

owners_rule := {"type": "PULL_REQUEST", "parameters": {"requireCodeOwnerReview": true}}

branch(name, update_rule, rules) := {"name": name, "refUpdateRule": update_rule, "rules": rules}

unprotected(name) := {
	"code": "GH-REPOSITORY-PROTECTION-1", "file": "", "line": 0,
	"message": $"Branch `{name}` is not protected.",
}

non_compliant(name, reasons) := {
	"code": "GH-REPOSITORY-PROTECTION-2",
	"file": "",
	"line": 0,
	"message": $"Branch `{name}` has non-compliant protection settings: {reasons}.",
}

owners := {"code_owner_approval_required": true}

test_branches if {
	cases := [
		{"branch": branch("main", null, []), "want": {unprotected("main")}},
		{"branch": branch("feature/x", null, []), "want": set()},
		{"branch": branch("release/a/b", null, []), "want": {unprotected("release/a/b")}},
		{"branch": branch("trunk", null, []), "default": "trunk", "want": {unprotected("trunk")}},
		{"branch": branch("main", classic(false, false), []), "want": set()},
		{"branch": branch("main", null, [rule("NON_FAST_FORWARD")]), "want": set()},
		{"branch": branch("main", classic(true, false), [rule("NON_FAST_FORWARD")]), "want": set()},
		{
			"branch": branch("main", null, [rule("CREATION")]),
			"want": {non_compliant("main", "force push is allowed")},
		},
		{
			"branch": branch("main", classic(true, false), []),
			"want": {non_compliant("main", "force push is allowed")},
		},
		{"branch": branch("main", classic(true, false), []), "config": {"allow_force_push": true}, "want": set()},
		{"branch": branch("main", classic(false, true), []), "config": owners, "want": set()},
		{"branch": branch("main", classic(false, false), [owners_rule]), "config": owners, "want": set()},
		{
			"branch": branch("main", classic(false, false), [rule("PULL_REQUEST")]), "config": owners,
			"want": {non_compliant("main", "code owner approval is not required")},
		},
		{
			"branch": branch("main", null, [rule("PULL_REQUEST")]), "config": owners,
			"want": {non_compliant("main", "force push is allowed, and code owner approval is not required")},
		},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"branches": [c.branch],
			"default_branch": object.get(c, "default", "main"),
			"config": object.union(config, object.get(c, "config", {})),
		}
	}
}
