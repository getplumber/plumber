package github.workflow.triggers.untrusted_artifacts_test

import data.github.workflow.triggers.untrusted_artifacts as policy

step(facts) := object.union(
	{
		"uses": "", "inputs": {}, "env": {}, "folder": ".", "commands": [], "parsed": true,
		"file": "deploy.yml", "line": 9, "index": 1, "until": 1, "later": [],
		"canceled": false, "conditions": [],
	},
	facts,
)

run(text) := {"text": text, "folder": ".", "script": "", "into": ".", "paths": []}

following(event) := {"key": $"workflow_run after {event}", "name": "workflow_run", "upstream": {"event": event}}

download := {
	"job": "deploy",
	"events": [following("push"), following("pull_request")],
	"conditions": [],
	"step": step({
		"uses": "actions/download-artifact@v8",
		"inputs": {"run-id": "${{ github.event.workflow_run.id }}", "github-token": "x"},
		"line": 6,
		"index": 0,
		"until": 0,
	}),
	"next": [step({"commands": [run("make deploy")]}), step({"commands": [run("make clean")], "index": 2})],
}

same_step := step({
	"commands": [run("gh run download ${E_github_event_workflow_run_id}"), run("make")],
	"line": 6,
})

cases := {
	"a later step": {"download": {}, "want": {"line 9"}},
	"the same step": {
		"download": {"step": same_step, "next": []},
		"want": {"line 6"},
	},
	"a step of the job that calls the action": {
		"download": {"next": [step({"commands": [run("make")], "file": "other.yml"})]},
		"want": {"the job that calls it"},
	},
	"files that are only read": {"download": {"next": [step({"commands": [run("cat x")]})]}, "want": set()},
	"no pull request before": {"download": {"events": [following("push")]}, "want": set()},
	"a condition that keeps the forks out": {
		"download": {"conditions": [{"text": "x", "excludes": ["workflow_run after pull_request"], "always": []}]},
		"want": set(),
	},
	"another download": {"download": {"step": step({})}, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	got := policy.deny with input as {"downloads": [object.union(download, tc.download)]}
	{message | some message in {found.message | some found in got}} == {message |
		some where in tc.want
		message := concat("", [
			"This step downloads the files of a run that a fork's pull request can start, ",
			$"and {where} runs them, so code from a fork runs with the repository's rights.",
		])
	}
	every found in got {
		object.remove(found, ["message"]) == {
			"code": "GH-WORKFLOW-TRIGGERS-4", "file": "deploy.yml", "line": 6, "job": "deploy",
			"refs": {"workflow_run after pull_request"},
		}
	}
}
