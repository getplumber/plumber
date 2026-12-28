package github.repository.protection.tags_test

import data.github.repository.protection.tags as policy

finding(message) := {"code": "GH-REPOSITORY-PROTECTION-3", "file": "", "line": 0, "message": message}

all_unprotected := finding("Tags are not protected by a rule on all tags (`~ALL`).")

all_creation := finding("Tags are not fully protected by rules on all tags (`~ALL`), tag creation is not restricted.")

unprotected := finding("Tag pattern `v*` is not protected.")

everything := ["UPDATE", "DELETION", "CREATION"]

ruleset(include, types) := {
	"enforcement": "ACTIVE",
	"names": include,
	"include": include,
	"exclude": [],
	"rules": [{"type": type} | some type in types],
}

test_all_tags if {
	cases := [
		{"want": set()},
		{"tags": ["v1"], "want": {all_unprotected}},
		{"triggers": [{"push": {"tags": ["v*"]}}], "want": {all_unprotected}},
		{"triggers": [{"push": {"tags-ignore": ["x"]}}], "want": {all_unprotected}},
		{"triggers": [{"release": {}}], "want": {all_unprotected}},
		{"triggers": [{"push": {}}, null], "want": set()},
		{"tags": ["v1"], "rulesets": [ruleset(["**"], everything)], "want": set()},
		{"tags": ["v1"], "rulesets": [ruleset(["**"], ["UPDATE", "DELETION"])], "want": {all_creation}},
		{
			"tags": ["v1"], "creation": false,
			"rulesets": [ruleset(["**"], ["UPDATE", "DELETION", "REQUIRED_SIGNATURES"])], "want": set(),
		},
		{
			"tags": ["v1"], "want": {all_unprotected},
			"rulesets": [object.union(ruleset(["**"], everything), {"enforcement": "EVALUATE"})],
		},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"tags": object.get(c, "tags", []),
			"rulesets": object.get(c, "rulesets", []),
			"triggers": object.get(c, "triggers", []),
			"patterns": [],
			"config": {"require_creation_restricted": object.get(c, "creation", true)},
		}
	}
}

test_patterns if {
	cases := [
		{"tags": ["x1"], "want": set()},
		{"tags": ["v1"], "want": {unprotected}},
		{"triggers": [{"push": {"tags": ["v*"]}}], "want": {unprotected}},
		{"triggers": [{"push": {"tags": ["w*"]}}], "want": set()},
		{"tags": ["v1"], "rulesets": [ruleset(["v*"], everything)], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"tags": object.get(c, "tags", []),
			"rulesets": object.get(c, "rulesets", []),
			"triggers": object.get(c, "triggers", []),
			"patterns": ["v*"],
			"config": {"require_creation_restricted": true},
		}
	}
}
