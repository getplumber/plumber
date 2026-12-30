package gitlab.attack.injected_text_test

import data.gitlab.attack.injected_text as policy

in_merge_requests := "$CI_PIPELINE_SOURCE == \"merge_request_event\""

rule(condition, when) := {"if": condition, "when": when, "file": ".gitlab-ci.yml", "line": 5}

variable := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": false, "masked": true}

request := {"rules": [rule(in_merge_requests, "")], "only": [], "ref": "CI_MERGE_REQUEST_TITLE", "workflow": []}

pipeline(tc) := {
	"jobs": [{
		"link": {"code": "GL-CI-SCRIPT-1", "file": ".gitlab-ci.yml", "line": 7, "refs": [tc.ref]},
		"name": "test",
		"file": ".gitlab-ci.yml",
		"line": 3,
		"rules": tc.rules,
		"only": tc.only,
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
	"a rule for branches": {"with": {"rules": [rule("$CI_COMMIT_BRANCH", "")]}, "found": false},
	"a rule for every pipeline": {"with": {"rules": [rule("", "always")]}, "found": true},
	"never in merge requests": {
		"with": {"rules": [rule(in_merge_requests, "never"), rule("", "always")]},
		"found": false,
	},
	"outside merge requests": {"with": {"rules": [rule("$CI_MERGE_REQUEST_IID == null", "")]}, "found": false},
	"its own branches only": {
		"with": {"rules": [rule("$CI_MERGE_REQUEST_SOURCE_PROJECT_PATH == $CI_PROJECT_PATH", "")]},
		"found": false,
	},
	"a pipeline without merge requests": {"with": {"workflow": [rule("$CI_COMMIT_BRANCH", "")]}, "found": false},
	"a pipeline of merge requests": {"with": {"workflow": [rule(in_merge_requests, "")]}, "found": true},
	"a protected variable": {"with": {"variable": {"protected": true}}, "found": false},
	"a variable of one environment": {"with": {"variable": {"environment": "production"}}, "found": false},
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
			},
			{"kind": "barrier", "text": "a member has to start the pipeline of a fork in this project"},
			{"kind": "target", "text": "the job holds `TOKEN`, set in the CI/CD settings"},
		],
	}}
}
