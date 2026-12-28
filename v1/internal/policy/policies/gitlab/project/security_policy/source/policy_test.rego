package gitlab.project.security_policy.source_test

import data.gitlab.project.security_policy.source as policy

linked := {"id": 42, "path": "acme/policies"}

unlinked := {"id": 0, "path": ""}

finding(message) := {"code": "GL-PROJECT-SECURITY-POLICY-1", "file": "", "line": 0, "message": message}

unread := "or the token can't read it"

none(expected) := finding($"No GitLab security policy project is linked to this project{expected}, {unread}.")

other(expected) := finding(concat("", [
	"The linked GitLab security policy project (id `42`, path `acme/policies`)",
	$" is not the expected one (expected {expected}).",
]))

test_security_policy_source if {
	cases := [
		{"config": {}, "project": linked, "want": set()},
		{"config": {}, "project": unlinked, "want": {none("")}},
		{"config": {"expected_project_id": 42}, "project": linked, "want": set()},
		{"config": {"expected_project_id": 42, "expected_project_path": "x"}, "project": linked, "want": set()},
		{"config": {"expected_project_id": 7}, "project": linked, "want": {other("id `7`")}},
		{
			"config": {"expected_project_id": 7, "expected_project_path": "acme/policies"},
			"project": linked, "want": {other("id `7`")},
		},
		{"config": {"expected_project_id": 7}, "project": unlinked, "want": {none(" (expected id `7`)")}},
		{"config": {"expected_project_path": "/Acme/Policies/"}, "project": linked, "want": set()},
		{"config": {"expected_project_path": "acme/x"}, "project": linked, "want": {other("path `acme/x`")}},
		{"config": {"expected_project_path": "acme/x"}, "project": unlinked, "want": {none(" (expected path `acme/x`)")}},
	]
	every c in cases {
		policy.deny == c.want with input as {"config": c.config, "project": c.project}
	}
}
