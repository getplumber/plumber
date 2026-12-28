package gitlab.ci.include.colliding_refs_test

import data.gitlab.ci.include.colliding_refs as policy

include(location, ref, branch, tag) := {
	"location": location, "ref": ref, "file": ".gitlab-ci.yml", "line": 3, "branch": branch, "tag": tag,
}

raised(location, ref) := {
	"code": "GL-CI-INCLUDE-1",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"message": concat("", [
		$"The include `{location}` pins the ref `{ref}`, ",
		"which resolves as both a tag and a branch in the source project.",
	]),
}

test_colliding_refs if {
	cases := [
		{
			"includes": [include("gitlab.com/c/scan/scan@v1", "v1", true, true)],
			"want": {raised("gitlab.com/c/scan/scan@v1", "v1")},
		},
		{"includes": [include("/t.yml", "main", true, true)], "want": {raised("/t.yml", "main")}},
		{"includes": [include("/u.yml", "v2", true, false)], "want": set()},
		{"includes": [include("/v.yml", "v3", false, false)], "want": set()},
		{"includes": [], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {"includes": c.includes}
	}
}
