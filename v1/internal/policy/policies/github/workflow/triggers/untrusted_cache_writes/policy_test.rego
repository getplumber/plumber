package github.workflow.triggers.untrusted_cache_writes_test

import data.github.workflow.triggers.untrusted_cache_writes as policy

base := {"possible": ["write"], "events": ["issue_comment"], "workflows": [], "jobs": [], "want": {"issue_comment"}}

cases := {
	"write": {},
	"write-only": {"possible": ["read", "write-only"]},
	"read": {"possible": ["read", "none"], "want": set()},
	"no value that can be told": {"possible": [], "want": set()},
	"a value GitHub refuses": {"possible": ["write", "all"], "want": set()},
	"the unsafe events only": {"events": ["fork", "push", "workflow_run"], "want": {"fork", "workflow_run"}},
	"safe events": {"events": ["push", "pull_request", "release"], "want": set()},
	"no event": {"events": [], "want": set()},
	"an exempt workflow": {"workflows": ["tri*.yml"], "want": set()},
	"an exempt job": {"jobs": ["triage/label"], "want": set()},
	"another exempt job": {"jobs": ["triage/greet"]},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as document(object.union(base, tc), false)
	{event | some f in found; some event in f.triggers} == object.union(base, tc).want
}

message_cases := {
	"on the job": {"workflow": false, "want": "`cache-mode: write`, so"},
	"on the workflow": {"workflow": true, "want": "`cache-mode: write` on its workflow, so"},
}

test_message[name] if {
	some name, tc in message_cases
	found := policy.deny with input as document(base, tc.workflow)
	found == {{
		"code": "GH-WORKFLOW-TRIGGERS-1",
		"file": "triage.yml",
		"line": 5,
		"job": "label",
		"triggers": {"issue_comment"},
		"refs": {"issue_comment"},
		"message": concat("", [
			$"Job `label` runs on `issue_comment` with {tc.want} ",
			"it can write caches that the runs of the default branch restore.",
		]),
	}}
}

document(tc, on_workflow) := {
	"jobs": [{
		"name": "label",
		"file": "triage.yml",
		"workflow": "triage.yml",
		"qualified": "triage/label",
		"cache_mode": {"value": "write", "possible": tc.possible, "line": 5, "inherited": on_workflow},
		"events": tc.events,
	}],
	"config": {"exempt_workflows": tc.workflows, "exempt_jobs": tc.jobs},
}
