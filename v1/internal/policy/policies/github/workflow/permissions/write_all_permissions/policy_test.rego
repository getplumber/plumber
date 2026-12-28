package github.workflow.permissions.write_all_permissions_test

import data.github.workflow.permissions.write_all_permissions as policy

denied := {
	"code": "GH-WORKFLOW-PERMISSIONS-2",
	"file": "ci.yml",
	"line": 2,
	"job": "build",
	"message": "Job `build` runs with `permissions: write-all`, so its token can write to everything.",
}

cases := {
	"write-all": {"permissions": {"value": "write-all", "line": 2}, "want": {denied}},
	"read-all": {"permissions": {"value": "read-all", "line": 2}, "want": set()},
	"scopes": {"permissions": {"value": {"contents": "write"}, "line": 2}, "want": set()},
	"no block": {"permissions": null, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	job := {"name": "build", "file": "ci.yml", "line": 4, "permissions": tc.permissions}
	found := policy.deny with input as {"jobs": [job]}
	found == tc.want
}
