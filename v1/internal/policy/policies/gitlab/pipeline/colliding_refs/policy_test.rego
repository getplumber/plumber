package gitlab.pipeline.colliding_refs_test

import data.gitlab.pipeline.colliding_refs as policy

include(location, ref, collides) := {
	"location": location, "ref": ref, "file": ".gitlab-ci.yml", "line": 3, "collides": collides,
}

raised(location, ref) := {
	"code": "ISSUE-402",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"message": concat("", [
		$"The include `{location}` pins the ref `{ref}`, ",
		"which resolves as both a tag and a branch in the source project.",
	]),
}

test_colliding_refs if {
	cases := [
		{"includes": [include("gitlab.com/c/scan/scan@v1", "v1", true)], "want": {raised("gitlab.com/c/scan/scan@v1", "v1")}},
		{"includes": [include("/t.yml", "main", true)], "want": {raised("/t.yml", "main")}},
		{"includes": [include("/u.yml", "v2", false)], "want": set()},
		{"includes": [], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {"includes": c.includes}
	}
}
