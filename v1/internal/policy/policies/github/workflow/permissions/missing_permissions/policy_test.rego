package github.workflow.permissions.missing_permissions_test

import data.github.workflow.permissions.missing_permissions as policy

cases := {
	"no block": {"permissions": null, "want": {4}},
	"an empty block": {"permissions": {"value": null, "line": 2}, "want": {4}},
	"no scope": {"permissions": {"value": {}, "line": 2}, "want": set()},
	"scopes": {"permissions": {"value": {"contents": "read"}, "line": 2}, "want": set()},
	"a shorthand": {"permissions": {"value": "read-all", "line": 2}, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	job := {"name": "build", "file": "ci.yml", "line": 4, "permissions": tc.permissions}
	found := policy.deny with input as {"jobs": [job]}
	{f.line | some f in found} == tc.want
}

test_message if {
	found := policy.deny with input as {"jobs": [{"name": "build", "file": "ci.yml", "line": 4, "permissions": null}]}
	found == {{
		"code": "GH-WORKFLOW-PERMISSIONS-1",
		"file": "ci.yml",
		"line": 4,
		"job": "build",
		"message": "Job `build` has no `permissions:` block, so its token gets the repository's default permissions.",
	}}
}
