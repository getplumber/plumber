package gitlab.project.members.quota_test

import data.gitlab.project.members.quota as policy

members := {"owner": 1, "maintainer": 3, "developer": 10, "total": 20}

finding(text) := {"code": "GL-PROJECT-MEMBERS-1", "file": "", "line": 0, "message": $"The project has {text}."}

test_member_quota if {
	cases := [
		{"config": {}, "want": set()},
		{"config": {"owner_min": 1, "owner_max": 1, "total_min": 20, "total_max": 20}, "want": set()},
		{"config": {"owner_min": 2}, "want": {finding("1 owner, below the quota minimum of 2")}},
		{"config": {"maintainer_max": 2}, "want": {finding("3 maintainers, above the quota maximum of 2")}},
		{"config": {"developer_max": 0}, "want": {finding("10 developers, above the quota maximum of 0")}},
		{
			"config": {"total_max": 19, "developer_min": 11},
			"want": {
				finding("20 members, above the quota maximum of 19"),
				finding("10 developers, below the quota minimum of 11"),
			},
		},
	]
	every c in cases {
		policy.deny == c.want with input as {"members": members, "config": c.config}
	}
}
