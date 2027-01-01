package github.attack.untrusted_code_test

import data.github.attack.untrusted_code as policy

head := "github.event.pull_request.head.sha"

head_repository := "${{ github.event.pull_request.head.repo.full_name }}"

started(name) := {
	"key": name, "name": name, "file": "ci.yml", "line": 2, "types": [],
	"upstream": {"event": "", "state": "", "types": []},
}

after(event, facts) := object.union(started("workflow_run"), {
	"key": $"workflow_run after {event}",
	"upstream": object.union({"event": event, "state": "active", "types": []}, facts),
})

step(facts) := object.union_n([
	{
		"uses": "", "inputs": {}, "env": {}, "folder": ".", "parsed": true,
		"file": "ci.yml", "line": 12, "conditions": [],
		"index": 1, "until": 1, "later": [], "canceled": false,
	},
	facts,
	{"commands": [
	{"text": text, "folder": ".", "script": "", "into": ".", "paths": []} |
		some text in object.get(facts, "commands", [])
	]},
])

when(text) := object.union(build, {"conditions": [{"text": text, "excludes": [], "always": []}]})

using(uses, inputs) := {"next": [step({"uses": uses, "inputs": inputs})]}

skipped := {"text": "x", "excludes": ["pull_request_target"], "always": []}

build := step({"commands": ["npm ci"]})

job := {
	"link": {"code": "GH-WORKFLOW-TRIGGERS-3", "file": "ci.yml", "line": 8, "refs": [head]},
	"texts": [],
	"file": "ci.yml",
	"line": 4,
	"state": "",
	"events": [started("pull_request_target")],
	"conditions": [],
	"environments": [],
	"secrets": [{"name": "KEY", "file": "ci.yml", "line": 14}],
	"permissions": [],
	"started": "ci.yml",
	"checkout": {"repository": "", "allows": "", "read": true, "refuses": false},
	"step": step({"uses": "actions/checkout@v4", "index": 0, "until": 0}),
	"next": [build],
}

fetching(ref, repository) := {"link": {"refs": [ref]}, "checkout": {"repository": repository}}

following(upstream, ref) := {
	"link": {"refs": [ref]},
	"events": [after(event, {}) | some event in upstream],
}

downloading(event, inputs) := {
	"link": {"refs": null},
	"events": [after(event, {})],
	"step": step({"uses": "actions/download-artifact@v8", "inputs": inputs}),
}

their_run := {"run-id": "${{ github.event.workflow_run.id }}", "github-token": "x"}

cases := {
	"the files of a pull request's run": {"job": downloading("pull_request", their_run), "want": {"D"}},
	"the files of another run": {"job": downloading("issues", their_run), "want": set()},
	"the files of this run": {"job": downloading("pull_request", {}), "want": set()},
	"the head of a pull request": {"job": {}, "want": {"E"}},
	"nothing to reach": {"job": {"secrets": []}, "want": set()},
	"another event": {"job": {"events": [started("push")]}, "want": set()},
	"a condition false for a stranger": {
		"job": {"conditions": [{"text": "x", "excludes": ["pull_request_target"], "always": []}]},
		"want": set(),
	},
	"the branch of a fork, in its repository": {"job": fetching("github.head_ref", head_repository), "want": {"E"}},
	"the branch of a fork, in this repository": {"job": fetching("github.head_ref", ""), "want": set()},
	"the commit, in this repository by name": {"job": fetching(head, "${{ github.repository }}"), "want": {"E"}},
	"the commit, in the fork": {"job": fetching(head, head_repository), "want": {"E"}},
	"a commit of another repository": {"job": fetching(head, "acme/tools"), "want": set()},
	"the pull request of a comment": {
		"job": {"link": {"refs": ["github.event.issue.number"]}, "events": [started("issue_comment")]},
		"want": {"E"},
	},
	"after a pull_request": {
		"job": following(["pull_request"], "github.event.workflow_run.head_sha"),
		"want": {"D"},
	},
	"after a pull_request_target, its commit is the base": {
		"job": following(["pull_request_target"], "github.event.workflow_run.head_sha"),
		"want": set(),
	},
	"after an issue": {"job": following(["issues"], "github.event.workflow_run.head_sha"), "want": set()},
	"after an issue, a branch of a fork": {
		"job": object.union(
			following(["issues"], "github.event.workflow_run.head_branch"),
			{"checkout": {"repository": "${{ github.event.workflow_run.head_repository.full_name }}"}},
		),
		"want": set(),
	},
	"a checkout that refuses": {"job": {"checkout": {"refuses": true}}, "want": set()},
	"a checkout told not to allow": {"job": {"checkout": {"refuses": true, "allows": "False"}}, "want": set()},
	"a checkout told to allow": {"job": {"checkout": {"refuses": true, "allows": "true"}}, "want": {"E"}},
	"a checkout that refuses, for a comment": {
		"job": {
			"link": {"refs": ["github.event.issue.number"]},
			"events": [started("issue_comment")],
			"checkout": {"refuses": true},
		},
		"want": {"E"},
	},
	"a checkout nobody read": {"job": {"checkout": {"read": false}}, "want": {"D"}},
	"a checkout nobody read, told to allow": {
		"job": {"checkout": {"read": false, "allows": "true"}},
		"want": {"E"},
	},
	"no step after": {"job": {"next": []}, "want": set()},
	"a step for another event": {
		"job": {"next": [object.union(build, {"conditions": [skipped]})]},
		"want": set(),
	},
	"an action of the repository": {"job": {"next": [step({"uses": "./build"})]}, "want": {"E"}},
	"an action that builds": {"job": using("Gradle/gradle-build-action@v3", {}), "want": {"E"}},
	"an image of their folder": {"job": using("docker/build-push-action@v6", {"context": "."}), "want": {"E"}},
	"an image of the event": {"job": using("docker/build-push-action@v6", {}), "want": {"D"}},
	"a script that loads their file": {
		"job": using("actions/github-script@v7", {"script": "const f = require('./scripts/report.js')"}),
		"want": {"E"},
	},
	"a script that starts a program": {
		"job": using("actions/github-script@v7", {"script": "await exec.exec('gtg')"}),
		"want": {"D"},
	},
	"a script that runs nothing of theirs": {
		"job": using("actions/github-script@v7", {"script": "const fs = require('fs')"}),
		"want": set(),
	},
	"a build behind a label": {
		"job": {"next": [when("contains(github.event.pull_request.labels.*.name, 'safe')")]},
		"want": {"D"},
	},
	"a build behind a label, then one without": {
		"job": {"next": [when("contains(github.event.pull_request.labels.*.name, 'safe')"), build]},
		"want": {"E"},
	},
	"a script nobody can read": {"job": {"next": [step({"parsed": false})]}, "want": {"D"}},
	"a commit of this repository, by its base": {
		"job": fetching(head, "${{ github.event.pull_request.base.repo.full_name }}"),
		"want": {"E"},
	},
	"a commit of this repository, by its name": {"job": fetching(head, "Acme/app"), "want": {"E"}},
	"an action nobody knows": {"job": {"next": [step({"uses": "acme/scan@v1"})]}, "want": {"D"}},
	"an unknown action, then a build": {
		"job": {"next": [step({"uses": "acme/scan@v1"}), build]},
		"want": {"E"},
	},
	"a program nobody knows": {"job": {"next": [step({"commands": ["gtg 12"]})]}, "want": {"D"}},
	"steps that run nothing of theirs": {
		"job": {"next": [step({"uses": "actions/setup-node@v4"}), step({"commands": ["git log"]})]},
		"want": set(),
	},
	"code put in the workspace by name": {"job": {"step": {"folder": "."}}, "want": {"E"}},
	"their code replaced before the build": {
		"job": {"next": [step({"uses": "actions/checkout@v4"}), object.union(build, {"index": 2, "until": 2})]},
		"want": set(),
	},
	"their code kept, another folder is filled": {
		"job": {"next": [step({"uses": "actions/checkout@v4", "folder": "tools"}), build]},
		"want": {"E"},
	},
	"their code fetched again": {
		"job": {"next": [step({"uses": "actions/checkout@v4", "inputs": {"ref": "${{ github.head_ref }}"}}), build]},
		"want": {"E"},
	},
	"a commit of a repository nobody knows": {"job": fetching(head, "${{ steps.pr.outputs.repo }}"), "want": {"D"}},
	"after both pull request events, the commit of the fork": {
		"job": following(["pull_request", "pull_request_target"], "github.event.workflow_run.head_sha"),
		"want": {"D"},
	},
	"after a pull_request_target, the branch of the fork": {
		"job": object.union(
			following(["pull_request", "pull_request_target"], "github.event.workflow_run.head_branch"),
			{"checkout": {"repository": "${{ github.event.workflow_run.head_repository.full_name }}"}},
		),
		"want": {"E"},
	},
	"code put in a folder": {"job": {"step": {"folder": "pr"}}, "want": {"D"}},
}

test_grade[name] if {
	some name, tc in cases
	found := policy.paths with input as {"restorers": [], "repository": "acme/app", "jobs": [object.union(job, tc.job)]}
	{p.grade | some p in found} == tc.want
}

test_path if {
	unknown := {"checkout": {"read": false}, "next": [step({"uses": "acme/scan@v1"})]}
	found := policy.paths with input as {"restorers": [], "repository": "acme/app", "jobs": [object.union(job, unknown)]}
	found == {{
		"grade": "D",
		"title": "Anyone who opens a pull request can use KEY",
		"whole": false,
		"steps": [
			{"kind": "entry", "file": "ci.yml", "line": 2, "text": "anyone can open a pull request"},
			{
				"kind": "link",
				"code": "GH-WORKFLOW-TRIGGERS-3",
				"file": "ci.yml",
				"line": 8,
				"text": "the job downloads their code",
			},
			{
				"kind": "link", "file": "ci.yml", "line": 12, "text": "their code runs",
				"technique": "T1677",
			},
			{
				"kind": "barrier",
				"file": "ci.yml",
				"line": 8,
				"text": "this version of the checkout may refuse a fork's code",
			},
			{
				"kind": "barrier",
				"file": "ci.yml",
				"line": 12,
				"text": "nothing proves that this step runs their code",
			},
			{
				"kind": "goal", "file": "ci.yml", "line": 14, "text": "the job holds `KEY`",
				"technique": "T1552",
			},
		],
	}}
}

test_step_after_the_checkout_named_first if {
	early := object.union(build, {"line": 6, "index": 0, "until": 2})
	late := object.union(build, {"line": 9, "index": 2, "until": 2})
	checkout := object.union(job.step, {"index": 1, "until": 1})
	found := policy.paths with input as {
		"repository": "acme/app", "restorers": [],
		"jobs": [object.union(job, {"step": checkout, "next": [early, late]})],
	}
	{s.line | some path in found; some s in path.steps; s.text == "their code runs"} == {9}
}
