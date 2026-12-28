package github.workflow.runners.authorized_runners_test

import data.github.workflow.runners.authorized_runners as policy

exactly(text) := {"source": text, "regex": $"^{text}$"}

config := {
	"applies_to": {"capabilities": ["secrets_access"], "all_jobs": false},
	"authorized_runners": [{"labels": [{
		"regex": "^corp$",
		"prefix": "corp", "suffix": "corp", "literal": true, "variable": false, "github_expression": false,
	}]}],
	"forbidden_labels": [],
	"forbid_github_or_gitlab_hosted_runners": true,
	"capabilities": [{"name": "secrets_access", "recognizers": [
		{"tool": "vault", "github_actions": [exactly("hashicorp/vault-action")], "commands": [exactly("vault read x")]},
		{"tool": "oidc", "github_permissions": [exactly("id-token:write")]},
		{"tool": "", "github_expressions": [exactly("secrets"), {"source": "secrets.*", "regex": `^secrets\..*$`}]},
	]}],
}

every_job := object.union(config, {"applies_to": {"capabilities": [], "all_jobs": true}})

label(text) := {"text": text, "match": lower(text), "variable": false, "prefix": lower(text), "suffix": lower(text)}

expression := {
	"text": "${{ inputs.os }}", "match": "${{ inputs.os }}",
	"variable": true, "values": ["", "\u0000\u0000"], "prefix": "", "suffix": "",
}

job(labels, subjects) := object.union(subjects, {
	"name": "build", "file": ".github/workflows/ci.yml", "line": 5,
	"requests": [{"labels": labels, "written": [], "matrix": {}}],
})

vault := {"github_actions": ["hashicorp/vault-action"]}

has(tool, runner) := concat("", [
	$"has the capability `secrets_access` (`{tool}`) and ",
	$"asks for the runner label `{runner}`, which a GitHub-hosted runner can pick up.",
])

cases := {
	"authorized": {"job": job([label("Corp")], vault), "config": config, "want": set()},
	"nothing asks for a runner": {
		"job": object.union(job([], vault), {"requests": []}), "config": config, "want": set(),
	},
	"a job that reads no secret": {
		"job": job([label("ubuntu-latest")], {"commands": ["make"]}), "config": config, "want": set(),
	},
	"an action that reads secrets": {
		"job": job([label("ubuntu-latest")], vault),
		"config": config,
		"want": {["GH-WORKFLOW-RUNNERS-1", has("vault", "ubuntu-latest")]},
	},
	"a permission": {
		"job": job([label("Windows-2025")], {"github_permissions": ["id-token:write"]}),
		"config": config,
		"want": {["GH-WORKFLOW-RUNNERS-1", has("oidc", "Windows-2025")]},
	},
	"an expression, and no tool": {
		"job": job([label("macos-15")], {"github_expressions": ["github.ref", "secrets.x"]}),
		"config": config,
		"want": {["GH-WORKFLOW-RUNNERS-1", has("secrets.*", "macos-15")]},
	},
	"the token every job has": {
		"job": job([label("ubuntu-latest")], {"github_expressions": ["secrets.github_token"]}),
		"config": config, "want": set(),
	},
	"every job, a self-hosted runner": {
		"job": job([label("self-hosted"), label("ubuntu-latest")], {}),
		"config": every_job,
		"want": {["GH-WORKFLOW-RUNNERS-1", concat("", [
			"asks for the runner labels `self-hosted`, `ubuntu-latest`, ",
			"which satisfies no authorized runner.",
		])]},
	},
	"an expression that could be a hosted runner": {
		"job": job([expression], {}),
		"config": every_job,
		"want": {["GH-WORKFLOW-RUNNERS-2", concat("", [
			"asks for the runner label `${{ inputs.os }}`, ",
			"which a GitHub-hosted runner could pick up depending on its expressions.",
		])]},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"jobs": [tc.job], "config": tc.config}
	found == {{
		"code": code, "file": ".github/workflows/ci.yml", "line": 5, "job": "build",
		"message": $"Job `build` {message}",
	} |
		some [code, message] in tc.want
	}
}
