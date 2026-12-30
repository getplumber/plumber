package gitlab.project.variables.protected_test

import data.gitlab.project.variables.protected as policy

variable(name, protected) := {
	"name": name,
	"type": "env_var",
	"environment": "*",
	"protected": protected,
	"masked": true,
}

raised(shown) := {
	"code": "GL-PROJECT-VARIABLES-1",
	"file": "",
	"line": 0,
	"refs": ["TOKEN"],
	"message": $"The CI/CD settings variable {shown} is not protected and reaches pipelines on unprotected branches.",
}

test_protected if {
	cases := [
		{"variables": [variable("TOKEN", false)], "want": {raised("`TOKEN`")}},
		{"variables": [variable("TOKEN", true)], "want": set()},
		{
			"variables": [variable("TOKEN", false), object.union(variable("TOKEN", false), {"environment": "production"})],
			"want": {raised("`TOKEN`"), raised("`TOKEN` (environment `production`)")},
		},
		{"variables": [], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {"variables": c.variables}
	}
}
