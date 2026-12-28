package gitlab.project.protection.tags_test

import data.gitlab.project.protection.tags as policy

finding(message) := {"code": "GL-PROJECT-PROTECTION-3", "file": "", "line": 0, "message": message}

all_unprotected := finding("Tags are not protected by a rule on all tags (`*`).")

all_creation := finding("Tags are not fully protected by rules on all tags (`*`), tag creation is not restricted.")

pattern_unprotected(pattern) := finding($"Tag pattern `{pattern}` is not protected.")

pattern_creation(pattern) := finding($"Tag pattern `{pattern}` is not fully protected, tag creation is not restricted.")

rule(pattern, levels) := {"pattern": pattern, "create_levels": levels}

tag_job(conditions) := {"only": [], "rules": [{"if": c, "when": ""} | some c in conditions]}

test_all_tags if {
	cases := [
		{"tags": [], "rules": [], "jobs": [], "want": set()},
		{"tags": ["v1"], "rules": [], "jobs": [], "want": {all_unprotected}},
		{"tags": ["v1"], "rules": [rule("**", [30])], "jobs": [], "want": {all_creation}},
		{"tags": ["v1"], "rules": [rule("**", [40, 0])], "jobs": [], "want": set()},
		{"tags": ["v1"], "rules": [rule("v**", [40])], "jobs": [], "want": {all_unprotected}},
		{"tags": ["v1"], "rules": [rule("**", [30])], "jobs": [], "creation": false, "want": set()},
		{"tags": [], "rules": [], "jobs": [{"only": ["tags"], "rules": []}], "want": {all_unprotected}},
		{"tags": [], "rules": [], "jobs": [tag_job(["$CI_COMMIT_TAG"])], "want": {all_unprotected}},
		{"tags": [], "rules": [], "jobs": [tag_job([`$CI_COMMIT_TAG != ""`])], "want": {all_unprotected}},
		{"tags": [], "rules": [], "jobs": [tag_job(["$CI_COMMIT_TAG == null", "!${CI_COMMIT_TAG}", ""])], "want": set()},
		{
			"tags": [], "rules": [],
			"jobs": [{"only": [], "rules": [{"if": "$CI_COMMIT_TAG", "when": "never"}]}],
			"want": set(),
		},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"tags": c.tags,
			"rules": c.rules,
			"jobs": c.jobs,
			"patterns": [],
			"config": {"require_creation_restricted": object.get(c, "creation", true)},
		}
	}
}

test_patterns if {
	cases := [
		{"patterns": ["v*"], "tags": ["v1"], "rules": [], "want": {pattern_unprotected("v*")}},
		{"patterns": ["v*"], "tags": ["x1"], "rules": [], "want": set()},
		{"patterns": ["v*"], "tags": ["v1"], "rules": [rule("v**", [40])], "want": set()},
		{"patterns": ["v*"], "tags": ["v1"], "rules": [rule("v*", [40])], "want": set()},
		{"patterns": ["v*"], "tags": ["v1", "v2"], "rules": [rule("v1", [40])], "want": {pattern_unprotected("v*")}},
		{"patterns": ["v*"], "tags": ["v1"], "rules": [rule("v**", [30])], "want": {pattern_creation("v*")}},
		{"patterns": ["v*"], "tags": ["v1", "v10"], "rules": [rule("v?", [40])], "want": {pattern_unprotected("v*")}},
	]
	every c in cases {
		policy.deny == c.want with input as {
			"tags": c.tags,
			"rules": c.rules,
			"jobs": [],
			"patterns": c.patterns,
			"config": {"require_creation_restricted": true},
		}
	}
}
