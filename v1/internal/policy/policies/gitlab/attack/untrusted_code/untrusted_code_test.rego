package gitlab.attack.untrusted_code_test

import data.gitlab.attack.untrusted_code as policy

requests := {
	"if": "$CI_PIPELINE_SOURCE == \"merge_request_event\"",
	"when": "",
	"starts": "yes",
	"partial": false,
	"file": ".gitlab-ci.yml",
	"line": 5,
}

job(name, text) := {
	"name": name,
	"file": ".gitlab-ci.yml",
	"line": 3,
	"rules": [requests],
	"only": [],
	"except": [],
	"environment": "",
	"scripts": [
		{"commands": ["echo start"], "parsed": true, "file": ".gitlab-ci.yml", "line": 7},
		{"commands": [text], "parsed": true, "file": ".gitlab-ci.yml", "line": 8},
	],
}

variable := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": false, "masked": true}

pipeline(jobs, refs) := {
	"code": "GL-PROJECT-VARIABLES-1",
	"unprotected": refs,
	"jobs": jobs,
	"workflow": [],
	"variables": [variable, object.union(variable, {"name": "SAFE", "protected": true})],
}

cases := {
	"a script of the repository": {"jobs": [job("test", "./test.sh")], "refs": ["TOKEN"], "want": 1},
	"two jobs, one path": {"jobs": [job("a", "make"), job("b", "make")], "refs": ["TOKEN"], "want": 1},
	"a script that runs nothing of theirs": {"jobs": [job("test", "echo hi")], "refs": ["TOKEN"], "want": 0},
	"a program nobody knows": {"jobs": [job("test", "gtg 12")], "refs": ["TOKEN"], "want": 1},
	"a script nobody can read": {
		"jobs": [object.union(job("a", ""), {"scripts": [{"commands": [], "parsed": false, "file": "x", "line": 1}]})],
		"refs": ["TOKEN"],
		"want": 1,
	},
	"a job without rules": {"jobs": [object.union(job("test", "make"), {"rules": []})], "refs": ["TOKEN"], "want": 0},
	"no job": {"jobs": [], "refs": ["TOKEN"], "want": 0},
	"a variable without a finding": {"jobs": [job("test", "make")], "refs": ["OTHER"], "want": 0},
}

test_count[name] if {
	some name, tc in cases
	found := policy.paths with input as pipeline(tc.jobs, tc.refs)
	count(found) == tc.want
}

test_also_the_variables_of_every_job if {
	jobs := [job("a", "make"), object.union(job("b", "make"), {"environment": "production"})]
	other := object.union(variable, {"name": "DEPLOY_KEY", "environment": "production"})
	names := ["TOKEN", "DEPLOY_KEY"]
	variables := [object.union(variable, {"environment": ""}), other]
	given := object.union(pipeline(jobs, names), {"variables": variables})
	found := policy.paths with input as given
	{link.refs[0] | some path in found; some link in path.also} == {"TOKEN", "DEPLOY_KEY"}
}

test_the_job_that_holds_the_most if {
	jobs := [job("a", "make"), object.union(job("b", "make"), {"environment": "production"})]
	other := object.union(variable, {"name": "DEPLOY_KEY", "environment": "production"})
	names := ["TOKEN", "DEPLOY_KEY"]
	given := object.union(pipeline(jobs, names), {"variables": [variable, other]})
	titles := {path.title | some path in policy.paths with input as given}
	titles == {"Anyone who opens a merge request can use DEPLOY_KEY and TOKEN"}
}

test_path if {
	found := policy.paths with input as pipeline([job("lint", "echo"), job("test", "make")], ["TOKEN"])
	found == {{
		"grade": "D",
		"title": "Anyone who opens a merge request can use TOKEN",
		"also": {{"code": "GL-PROJECT-VARIABLES-1", "file": "", "line": 0, "refs": ["TOKEN"]}},
		"steps": [
			{
				"kind": "entry",
				"file": ".gitlab-ci.yml",
				"line": 5,
				"text": "a merge request starts the job `test`",
			},
			{
				"kind": "link", "file": ".gitlab-ci.yml", "line": 8, "text": "their code runs",
				"technique": "T1677",
			},
			{
				"kind": "link",
				"code": "GL-PROJECT-VARIABLES-1",
				"text": "every merge request pipeline gets TOKEN, which isn't protected",
			},
			{"kind": "barrier", "text": "a member has to start the pipeline of a fork in this project"},
			{
				"kind": "goal", "text": "the job holds `TOKEN`, set in the CI/CD settings",
				"technique": "T1552",
			},
		],
	}}
}

test_a_certain_job_comes_first if {
	found := policy.paths with input as pipeline([job("scan", "gtg"), job("test", "make")], ["TOKEN"])
	some path in found
	path.steps[0].text == "a merge request starts the job `test`"
	count([step | some step in path.steps; step.kind == "barrier"]) == 1
}

draft := {
	"if": "$CI_MERGE_REQUEST_TITLE =~ /^Draft:/",
	"when": "never",
	"file": ".gitlab-ci.yml",
	"line": 1,
}

test_the_rules_of_the_workflow if {
	jobs := [object.union(job("test", "make"), {"rules": []})]
	all_requests := object.union(pipeline(jobs, ["TOKEN"]), {"workflow": [requests]})
	count(policy.paths) == 1 with input as all_requests
	not_drafts := object.union(pipeline(jobs, ["TOKEN"]), {"workflow": [draft, requests]})
	count(policy.paths) == 1 with input as not_drafts
}
