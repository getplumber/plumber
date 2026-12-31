package gitlab.attack.injected_text_test

import data.gitlab.attack.injected_text as policy

in_merge_requests := "$CI_PIPELINE_SOURCE == \"merge_request_event\""

rule(starts, when) := {
	"if": in_merge_requests, "when": when, "starts": starts, "partial": false,
	"file": ".gitlab-ci.yml", "line": 5,
}

partly(rule) := object.union(rule, {"partial": true})

about(condition) := object.union(rule("maybe", ""), {"if": condition})

variable := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": false, "masked": true}

request := {
	"rules": [rule("yes", "")], "only": [], "except": [],
	"environment": "", "ref": "CI_MERGE_REQUEST_TITLE", "workflow": [],
}

pipeline(tc) := {
	"jobs": [{
		"link": {"code": "GL-CI-SCRIPT-1", "file": ".gitlab-ci.yml", "line": 7, "refs": [tc.ref]},
		"name": "test",
		"file": ".gitlab-ci.yml",
		"line": 3,
		"rules": tc.rules,
		"only": tc.only,
		"except": tc.except,
		"environment": tc.environment,
	}],
	"workflow": tc.workflow,
	"variables": [object.union(variable, object.get(tc, "variable", {}))],
}

cases := {
	"a rule for merge requests": {"with": {}, "found": true},
	"a branch name": {"with": {"ref": "CI_COMMIT_REF_NAME"}, "found": true},
	"a variable nobody outside writes": {"with": {"ref": "CI_COMMIT_TAG"}, "found": false},
	"no rule": {"with": {"rules": []}, "found": false},
	"only merge requests": {"with": {"rules": [], "only": ["merge_requests"]}, "found": true},
	"only branches": {"with": {"rules": [], "only": ["branches"]}, "found": false},
	"a rule for branches": {"with": {"rules": [rule("no", "")]}, "found": false},
	"a rule for every pipeline": {"with": {"rules": [rule("yes", "always")]}, "found": true},
	"never in merge requests": {
		"with": {"rules": [rule("yes", "never"), rule("yes", "always")]},
		"found": false,
	},
	"never for some files": {
		"with": {"rules": [partly(rule("yes", "never")), rule("yes", "always")]},
		"found": true,
	},
	"never for some merge requests": {
		"with": {"rules": [rule("maybe", "never"), rule("yes", "")]},
		"found": true,
	},
	"some merge requests": {"with": {"rules": [about("$CI_MERGE_REQUEST_LABELS =~ /x/")]}, "found": true},
	"a variable nobody knows": {"with": {"rules": [about("$NIGHTLY")]}, "found": false},
	"every pipeline of the project": {"with": {"rules": [], "workflow": [rule("yes", "")]}, "found": true},
	"every pipeline except merge requests": {
		"with": {"rules": [], "workflow": [rule("yes", "")], "except": ["merge_requests"]},
		"found": false,
	},
	"a pipeline without merge requests": {"with": {"workflow": [rule("no", "")]}, "found": false},
	"a pipeline of merge requests": {"with": {"workflow": [rule("yes", "")]}, "found": true},
	"a protected variable": {"with": {"variable": {"protected": true}}, "found": false},
	"a variable of one environment": {"with": {"variable": {"environment": "production"}}, "found": false},
	"a variable of an environment with a brace": {
		"with": {"environment": "review/{a", "variable": {"environment": "review/{*"}},
		"found": true,
	},
	"a variable of the job's environment": {
		"with": {"environment": "review/$CI_COMMIT_REF_SLUG", "variable": {"environment": "review/*"}},
		"found": true,
	},
	"a password": {"with": {"variable": {"masked": false, "name": "DB_PASS"}}, "found": true},
	"a second key": {"with": {"variable": {"masked": false, "name": "DEPLOY_KEY2"}}, "found": true},
	"keys": {"with": {"variable": {"masked": false, "name": "SSH_KEYS"}}, "found": true},
	"an address": {"with": {"variable": {"masked": false, "name": "KEYCLOAK_URL"}}, "found": false},
	"a file": {"with": {"variable": {"masked": false, "name": "KUBECONFIG", "type": "file"}}, "found": true},
	"a name that says it is a secret": {"with": {"variable": {"masked": false}}, "found": true},
	"a variable that isn't a secret": {"with": {"variable": {"masked": false, "name": "REGION"}}, "found": false},
}

test_paths[name] if {
	some name, tc in cases
	found := policy.paths with input as pipeline(object.union(request, tc["with"]))
	{p.grade | some p in found} == {"D" | tc.found}
}

test_path if {
	found := policy.paths with input as pipeline(request)
	found == {{
		"grade": "D",
		"title": "Anyone who opens a merge request can use TOKEN",
		"steps": [
			{
				"kind": "entry",
				"file": ".gitlab-ci.yml",
				"line": 5,
				"text": "a merge request starts the job `test`",
			},
			{
				"kind": "link",
				"code": "GL-CI-SCRIPT-1",
				"file": ".gitlab-ci.yml",
				"line": 7,
				"text": "their text runs as code",
				"technique": "T1677",
			},
			{"kind": "barrier", "text": "a member has to start the pipeline of a fork in this project"},
			{
				"kind": "goal", "text": "the job holds `TOKEN`, set in the CI/CD settings",
				"technique": "T1552",
			},
		],
	}}
}

test_a_secret_of_two_environments if {
	twice := {"variables": [variable, object.union(variable, {"environment": "prod"})]}
	jobs := object.union(pipeline(object.union(request, {"environment": "prod"})), twice)
	{p.title | some p in policy.paths with input as jobs} == {"Anyone who opens a merge request can use TOKEN"}
}
