package gitlab.attack.cached_code_test

import data.gitlab.attack.cached_code as policy

rule(starts, outside) := {
	"if": "$X", "when": "", "starts": starts, "outside": outside, "partial": false,
	"file": ".gitlab-ci.yml", "line": 5,
}

cache(name, line) := {
	"name": name, "fallback_keys": [], "policy": "", "unprotected": false, "links": [],
	"file": ".gitlab-ci.yml", "line": line,
}

setting := {"code": "GL-PROJECT-CACHE-1", "file": "", "line": 0, "refs": []}

shared := {"links": [{"code": "GL-CI-CACHE-1", "file": ".gitlab-ci.yml", "line": 14, "refs": ["npm"]}, setting]}

job(name, line, rules, text) := {
	"name": name, "file": ".gitlab-ci.yml", "line": line,
	"rules": rules, "only": [], "except": [], "environment": "",
	"scripts": [{"commands": [text], "parsed": true, "file": ".gitlab-ci.yml", "line": line + 1}],
}

lint := object.union(job("lint", 3, [rule("yes", "no")], "npm ci"), {"caches": [cache("npm", 7)]})

publish := object.union(
	job("publish", 10, [rule("no", "maybe")], "npm publish"),
	{"caches": [object.union(cache("npm", 14), shared)]},
)

variable := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": true, "masked": true}

pipeline(writer, reader, settings) := object.union({"jobs": [writer, reader], "workflow": []}, settings)

named(name) := [cache(name, 7)]

restored(changes) := [object.union_n([cache("npm", 14), shared, changes])]

never(outside, partial) := object.union(rule("no", outside), {"when": "never", "partial": partial})

cases := {
	"a shared cache": {"writer": {}, "reader": {}, "want": [0]},
	"a cache of its own": {"writer": {}, "reader": {"caches": [cache("npm", 14)]}, "want": []},
	"another name": {"writer": {"caches": named("yarn")}, "reader": {}, "want": []},
	"a fallback name": {
		"writer": {"caches": named("yarn")},
		"reader": {"caches": restored({"fallback_keys": ["yarn"]})},
		"want": [0],
	},
	"a name that isn't known": {
		"writer": {"caches": named("")},
		"reader": {"caches": restored({"name": ""})},
		"want": [],
	},
	"a name of each branch, which a stranger picks": {
		"writer": {"caches": named("$CI_COMMIT_REF_SLUG")},
		"reader": {"caches": restored({"name": "$CI_COMMIT_REF_SLUG"})},
		"want": [0],
	},
	"a name of each branch, restored from main": {
		"writer": {"caches": named("npm-$CI_COMMIT_REF_SLUG")},
		"reader": {"caches": restored({"name": "npm-main"})},
		"want": [0],
	},
	"a name of each branch, with another start": {
		"writer": {"caches": named("npm-$CI_COMMIT_REF_SLUG")},
		"reader": {"caches": restored({"name": "gems-main"})},
		"want": [],
	},
	"a name of each branch, restored from a commit": {
		"writer": {"caches": named("$CI_COMMIT_REF_SLUG")},
		"reader": {"caches": restored({"name": "$CI_COMMIT_SHA"})},
		"want": [],
	},
	"a name of each commit": {
		"writer": {"caches": named("$CI_COMMIT_SHA")},
		"reader": {"caches": restored({"name": "$CI_COMMIT_SHA"})},
		"want": [],
	},
	"a name of each job": {
		"writer": {"caches": named("$CI_JOB_NAME")},
		"reader": {"caches": restored({"name": "$CI_JOB_NAME"})},
		"want": [],
	},
	"a name of each job, in the same job": {
		"writer": {"caches": []},
		"reader": {
			"rules": [rule("yes", "maybe")],
			"caches": restored({"name": "$CI_JOB_NAME"}),
		},
		"want": [0],
	},
	"a name that says whether the branch is protected": {
		"writer": {"caches": named("$CI_COMMIT_REF_PROTECTED")},
		"reader": {"caches": restored({"name": "$CI_COMMIT_REF_PROTECTED"})},
		"want": [],
	},
	"a name of each node": {
		"writer": {"caches": named("$CI_NODE_INDEX")},
		"reader": {"caches": restored({"name": "$CI_NODE_INDEX"})},
		"want": [0],
	},
	"one job with a doubt": {
		"writer": {"caches": []},
		"reader": {
			"rules": [rule("yes", "maybe")],
			"scripts": [{"commands": ["gtg"], "parsed": true, "file": "x", "line": 1}],
		},
		"want": [1],
	},
	"a release that leaves out main and the tags": {
		"writer": {},
		"reader": {"rules": [], "except": ["main", "tags"]},
		"want": [],
	},
	"a job that leaves out the tags only": {
		"writer": {},
		"reader": {"rules": [], "except": ["tags"]},
		"want": [0],
	},
	"only restored by the merge request": {
		"writer": {"caches": [object.union(cache("npm", 7), {"policy": "pull"})]},
		"reader": {},
		"want": [],
	},
	"only saved by the release": {"writer": {}, "reader": {"caches": restored({"policy": "push"})}, "want": []},
	"a release that starts in merge requests only": {
		"writer": {},
		"reader": {"rules": [rule("yes", "no")]},
		"want": [],
	},
	"a release that never runs": {
		"writer": {},
		"reader": {"rules": [never("yes", false), rule("no", "maybe")]},
		"want": [],
	},
	"a release that runs unless a file changed": {
		"writer": {},
		"reader": {"rules": [never("yes", true), rule("no", "maybe")]},
		"want": [0],
	},
	"a release without rules": {"writer": {}, "reader": {"rules": []}, "want": [0]},
	"a release for tags": {"writer": {}, "reader": {"rules": [], "only": ["tags"]}, "want": [0]},
	"only merge requests": {"writer": {}, "reader": {"rules": [], "only": ["merge_requests"]}, "want": []},
	"a program nobody knows in the release": {
		"writer": {},
		"reader": {"scripts": [{"commands": ["gtg"], "parsed": true, "file": "x", "line": 1}]},
		"want": [1],
	},
	"a release that runs nothing": {
		"writer": {},
		"reader": {"scripts": [{"commands": ["echo hi"], "parsed": true, "file": "x", "line": 1}]},
		"want": [],
	},
	"no secret in this environment": {
		"writer": {}, "reader": {},
		"variables": [object.union(variable, {"environment": "staging"})],
		"want": [],
	},
	"a pipeline for merge requests only": {
		"writer": {}, "reader": {},
		"workflow": [rule("yes", "no")],
		"want": [],
	},
	"a pipeline for both": {
		"writer": {}, "reader": {},
		"workflow": [rule("yes", "maybe")],
		"want": [0],
	},
}

test_doubts[name] if {
	some name, tc in cases
	settings := object.union({"variables": [variable]}, object.filter(tc, ["workflow", "variables"]))
	jobs := pipeline(object.union(lint, tc.writer), object.union(publish, tc.reader), settings)
	found := policy.paths with input as jobs
	[n | some p in found; n := count([s | some s in p.steps; s.kind == "barrier"]) - 1] == tc.want
}

test_the_job_that_holds_the_most if {
	other := {"name": "KEY", "type": "env_var", "environment": "production", "protected": true, "masked": true}
	deploy := object.union(publish, {"name": "deploy", "environment": "production"})
	given := {"jobs": [lint, publish, deploy], "workflow": [], "variables": [variable, other]}
	titles := {path.title | some path in policy.paths with input as given}
	titles == {"Anyone who opens a merge request can use KEY and TOKEN"}
}

test_path if {
	found := policy.paths with input as pipeline(lint, publish, {"variables": [variable]})
	found == {{
		"grade": "D",
		"title": "Anyone who opens a merge request can use TOKEN",
		"also": {shared.links[0], setting},
		"steps": [
			{"kind": "entry", "file": ".gitlab-ci.yml", "line": 5, "text": "a merge request starts the job `lint`"},
			{
				"kind": "link", "file": ".gitlab-ci.yml", "line": 4, "text": "their code runs",
				"technique": "T1677",
			},
			{"kind": "link", "file": ".gitlab-ci.yml", "line": 7, "text": "the job `lint` saves the cache `npm`"},
			{
				"kind": "link", "code": "GL-CI-CACHE-1", "file": ".gitlab-ci.yml", "line": 14,
				"text": "the job `publish` restores it outside merge requests",
			},
			{
				"kind": "link", "file": ".gitlab-ci.yml", "line": 11,
				"text": "the job `publish` can run their files from the cache",
			},
			{"kind": "barrier", "text": "a member has to start the pipeline of a fork in this project"},
			{
				"kind": "goal", "text": "the job holds `TOKEN`, set in the CI/CD settings",
				"technique": "T1552",
			},
		],
	}}
}
