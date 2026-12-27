package lib.protection_test

import data.lib.protection

all_kinds := ["update", "deletion", "creation"]

rule(include, exclude, protects) := {
	"names": include,
	"include": include,
	"exclude": exclude,
	"protects": protects,
}

test_scoped if {
	names := {"main", "release/1", "x"}
	config := {"name_patterns": ["release/*"], "default_must_be_protected": true}
	protection.scoped(names, "main", config) == {"main", "release/1"}
	protection.scoped(names, "main", {"default_must_be_protected": false}) == set()
	protection.scoped(names, "trunk", config) == {"release/1"}
}

test_unprotected_message if protection.unprotected_message("x") == "Branch `x` is not protected."

test_non_compliant_message[list] if {
	some list, text in {["a"]: "a", ["a", "b"]: "a, and b", ["a", "b", "c"]: "a, b, and c"}
	want := $"Branch `x` has non-compliant protection settings: {text}."
	protection.non_compliant_message("x", list) == want
}

test_in_use if protection.in_use(["v*", "x*"], ["v1", "v2/a"]) == {"v*": {"v1"}}

test_required if {
	protection.required(true) == all_kinds
	protection.required(false) == ["update", "deletion"]
}

test_missing if {
	full := {"update", "deletion", "creation"}
	cases := [
		{"rules": [], "tags": {"v1"}, "want": all_kinds},
		{"rules": [rule(["v*"], [], full)], "tags": {"v1"}, "want": []},
		{"rules": [rule(["**"], [], full)], "tags": set(), "want": []},
		{"rules": [rule(["**"], ["v1"], full)], "tags": {"v1"}, "want": all_kinds},
		{"rules": [rule(["**"], ["v**"], full)], "tags": {"v1"}, "want": all_kinds},
		{"rules": [rule(["v*"], ["v*"], full)], "tags": {"v1"}, "want": all_kinds},
		{
			"rules": [rule(["**"], [], {"update"}), rule(["v*"], [], {"deletion"})], "tags": {"v1"},
			"want": ["creation"],
		},
	]
	every c in cases {
		protection.missing({"v*": c.tags}, c.rules, all_kinds) == {"v*": c.want | c.want != []}
	}
}

test_missing_class if {
	written := object.union(rule(["rel/{**/,}v[0-9]*"], [], {"update"}), {"names": ["rel/**/v[0-9]*"]})
	protection.missing({"rel/**/v[0-9]*": {"rel/a/v1"}}, [written], ["update"]) == {}
}

test_pattern_messages if {
	rules := [rule(["v*"], [], {"deletion"})]
	protection.pattern_messages({"v*": set(), "x*": set()}, rules, all_kinds) == {
		concat("", [
			"Tag pattern `v*` is not fully protected, tag updates are not blocked",
			" and tag creation is not restricted.",
		]),
		"Tag pattern `x*` is not protected.",
	}
}

test_all_messages if {
	protection.all_messages("*", [], all_kinds) == {"Tags are not protected by a rule on all tags (`*`)."}
	rules := [rule(["**"], [], {"update", "creation"}), rule(["**"], ["x"], {"deletion"})]
	protection.all_messages("*", rules, all_kinds) == {concat("", [
		"Tags are not fully protected by rules on all tags (`*`),",
		" tag deletions are not blocked.",
	])}
	protection.all_messages("*", rules, ["update"]) == set()
}
