package gitlab.project.variables.masked_test

import data.gitlab.project.variables.masked as policy

variable(name, type, masked) := {
	"name": name,
	"type": type,
	"environment": "*",
	"protected": true,
	"masked": masked,
}

raised(shown) := {
	"code": "GL-PROJECT-VARIABLES-2",
	"file": "",
	"line": 0,
	"message": $"The CI/CD settings variable {shown} is not masked and its value prints in job logs.",
}

test_masked if {
	cases := [
		{"variables": [variable("TOKEN", "env_var", false)], "want": {raised("`TOKEN`")}},
		{"variables": [variable("TOKEN", "env_var", true)], "want": set()},
		{"variables": [variable("KUBECONFIG", "File", false)], "want": set()},
		{
			"variables": [
				variable("TOKEN", "env_var", false),
				object.union(variable("TOKEN", "env_var", false), {"environment": "production"}),
			],
			"want": {raised("`TOKEN`"), raised("`TOKEN` (environment `production`)")},
		},
		{"variables": [], "want": set()},
	]
	every c in cases {
		policy.deny == c.want with input as {"variables": c.variables}
	}
}
