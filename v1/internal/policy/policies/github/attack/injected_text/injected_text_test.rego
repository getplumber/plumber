package github.attack.injected_text_test

import data.github.attack.injected_text as policy

title := "github.event.issue.title"

branch := "github.head_ref"

run_title := "github.event.workflow_run.display_title"

secret := {"name": "KEY", "file": "ci.yml", "line": 9}

started(name) := {
	"key": name, "name": name, "file": "ci.yml", "line": 2, "types": [],
	"upstream": {"event": "", "state": "", "types": []},
}

after(event, facts) := object.union(started("workflow_run"), {
	"key": $"workflow_run after {event}",
	"upstream": object.union({"event": event, "state": "active", "types": []}, facts),
})

job := {
	"link": {"code": "GH-WORKFLOW-RUN-1", "file": "action.yml", "line": 7, "refs": [title]},
	"texts": [],
	"file": "ci.yml",
	"line": 4,
	"events": [started("issues")],
	"conditions": [],
	"state": "",
	"environments": [],
	"secrets": [secret],
	"permissions": [],
	"started": "ci.yml",
}

with_refs(refs) := {"link": object.union(job.link, {"refs": refs})}

upstream(events) := object.union(
	with_refs([run_title]),
	{"events": [after(event, {}) | some event in events]},
)

condition(text) := {"conditions": [{"text": text, "excludes": [], "always": []}]}

environment(facts) := object.union(
	{"event": "issues", "name": "prod", "unread": "", "file": "gate.yml", "line": 6, "known": true, "rules": []},
	facts,
)

permission(scope, level) := {
	"secrets": [],
	"permissions": [{"scope": scope, "level": level, "file": "ci.yml", "line": 3}],
}

letters := {
	"an issue": {"job": {}, "want": {"E"}},
	"a push": {"job": {"events": [started("push")]}, "want": set()},
	"a pull request of a fork, without secrets": {
		"job": object.union(with_refs([branch]), {"events": [started("pull_request")]}),
		"want": set(),
	},
	"the branch of a pull_request_target": {
		"job": object.union(with_refs([branch]), {"events": [started("pull_request_target")]}),
		"want": {"E"},
	},
	"a text the event doesn't carry": {"job": with_refs([branch]), "want": set()},
	"nothing to reach": {"job": {"secrets": []}, "want": set()},
	"an environment nobody read": {"job": {"environments": [environment({"known": false})]}, "want": {"D"}},
	"a workflow nobody read": {
		"job": {"environments": [environment({"name": "", "unread": "acme/ci/x.yml@v1", "known": false})]},
		"want": {"D"},
	},
	"an environment with a reviewer": {
		"job": {"environments": [environment({"rules": ["branch_policy", "required_reviewers"]})]},
		"want": {"D"},
	},
	"an environment without a reviewer": {
		"job": {"environments": [environment({"rules": ["branch_policy", "wait_timer"]})]},
		"want": {"E"},
	},
	"an environment of another event": {
		"job": {"environments": [environment({"event": "push", "known": false})]},
		"want": {"E"},
	},
	"a disabled workflow": {"job": {"state": "disabled_inactivity"}, "want": set()},
	"an active workflow": {"job": {"state": "active"}, "want": {"E"}},
	"a label": {"job": {"events": [object.union(started("issues"), {"types": ["labeled"]})]}, "want": {"D"}},
	"a label or an opening": {
		"job": {"events": [object.union(started("issues"), {"types": ["labeled", "opened"]})]},
		"want": {"E"},
	},
	"a condition false for the event": {
		"job": {"conditions": [{"text": "x", "excludes": ["issues"], "always": []}]},
		"want": set(),
	},
	"a condition on a label": {"job": condition("contains(github.event.issue.labels.*.name, 'ok')"), "want": {"D"}},
	"a condition on a missing label": {
		"job": condition("!contains(github.event.issue.labels.*.name, 'wontfix')"),
		"want": {"E"},
	},
	"a condition on the author": {"job": condition("github.actor == 'ann'"), "want": {"D"}},
	"a condition always true for the event": {
		"job": {"conditions": [{"text": "github.event.label.name == 'x'", "excludes": [], "always": ["issues"]}]},
		"want": {"E"},
	},
	"a command about labels": {"job": condition("contains(github.event.comment.body, '/label')"), "want": {"E"}},
	"a condition on a member's action": {"job": condition("github.event.action == 'labeled'"), "want": {"D"}},
	"a condition on an action of anyone or of a member": {
		"job": condition("github.event.action == 'opened' || github.event.action == 'transferred'"),
		"want": {"E"},
	},
	"a condition on people who aren't members": {
		"job": condition("github.event.issue.author_association != 'MEMBER'"),
		"want": {"E"},
	},
	"a condition on known contributors": {
		"job": condition("github.event.issue.author_association != 'NONE'"),
		"want": {"D"},
	},
	"a pull request that isn't merged": {"job": condition("!github.event.pull_request.merged"), "want": {"E"}},
	"a merged pull request": {"job": condition("github.event.pull_request.merged == true"), "want": {"D"}},
	"a condition on another action": {"job": condition("github.event.action != 'labeled'"), "want": {"E"}},
	"a condition on anyone's action": {"job": condition("github.event.action == 'opened'"), "want": {"E"}},
	"a condition on an account number": {"job": condition("github.actor_id == '12'"), "want": {"D"}},
	"a condition on another account number": {"job": condition("github.event.sender.id != 12"), "want": {"E"}},
	"a deleted issue": {"job": {"events": [object.union(started("issues"), {"types": ["deleted"]})]}, "want": {"D"}},
	"a deleted comment": {
		"job": {"events": [object.union(started("issue_comment"), {"types": ["deleted"]})]},
		"want": {"E"},
	},
	"a condition on another author": {"job": condition("github.actor != 'renovate[bot]'"), "want": {"E"}},
	"a condition on an earlier check": {"job": condition("needs.permission.outputs.ok == 'true'"), "want": {"D"}},
	"a condition on the text": {"job": condition("contains(github.event.issue.title, 'x')"), "want": {"E"}},
	"after a pull_request": {"job": upstream(["pull_request"]), "want": {"D"}},
	"after a pull_request_target": {"job": upstream(["pull_request_target"]), "want": {"E"}},
	"after a disabled workflow": {
		"job": object.union(upstream([]), {"events": [after("pull_request", {"state": "disabled_manually"})]}),
		"want": set(),
	},
	"after an issue, its title": {"job": upstream(["issues"]), "want": {"E"}},
	"after an issue, with an environment": {
		"job": object.union(
			upstream(["issues"]),
			{"environments": [environment({"event": "workflow_run after issues", "known": false})]},
		),
		"want": {"D"},
	},
	"after an issue, a branch": {
		"job": object.union(upstream(["issues"]), with_refs(["github.event.workflow_run.head_branch"])),
		"want": set(),
	},
	"after the label of an issue": {
		"job": object.union(upstream([]), {"events": [after("issues", {"types": ["labeled"]})]}),
		"want": {"D"},
	},
	"after both kinds of pull requests": {"job": upstream(["pull_request", "pull_request_target"]), "want": {"E"}},
	"after a push": {"job": upstream(["push"]), "want": set()},
	"the event with the fewest barriers": {
		"job": {"events": [
			object.union(started("issues"), {"types": ["labeled"]}),
			started("issue_comment"),
		]},
		"want": {"E"},
	},
}

test_grade[name] if {
	some name, tc in letters
	found := policy.paths with input as {"restorers": [], "jobs": [object.union(job, tc.job)]}
	{p.grade | some p in found} == tc.want
}

titles := {
	"a secret": {"job": {}, "want": {"Anyone who opens an issue can use KEY"}},
	"every secret": {
		"job": {"secrets": [object.union(secret, {"name": "*"})]},
		"want": {"Anyone who opens an issue can use every secret of the repository"},
	},
	"the token": {
		"job": permission("contents", "write"),
		"want": {"Anyone who opens an issue can write to the repository"},
	},
	"a token that reads": {"job": permission("contents", "read"), "want": set()},
	"a token that writes something else": {"job": permission("checks", "write"), "want": set()},
}

test_title[name] if {
	some name, tc in titles
	found := policy.paths with input as {"restorers": [], "jobs": [object.union(job, tc.job)]}
	{p.title | some p in found} == tc.want
}

test_steps if {
	asked := object.union(job, {"environments": [environment({"known": false})]})
	found := policy.paths with input as {"restorers": [], "jobs": [asked]}
	{p.steps | some p in found} == {[
		{"kind": "entry", "file": "ci.yml", "line": 2, "text": "anyone can open an issue"},
		{
			"kind": "link",
			"code": "GH-WORKFLOW-RUN-1",
			"file": "action.yml",
			"line": 7,
			"text": "their text runs as code",
			"technique": "T1677",
		},
		{
			"kind": "barrier",
			"file": "gate.yml",
			"line": 6,
			"text": "the environment `prod` may ask for an approval first",
		},
		{
			"kind": "goal", "file": "ci.yml", "line": 9, "text": "the job holds `KEY`",
			"technique": "T1552",
		},
	]}
}

test_title_after_an_issue if {
	found := policy.paths with input as {"restorers": [], "jobs": [object.union(job, upstream(["issues"]))]}
	{p.title | some p in found} == {"Anyone who opens an issue can use KEY"}
}
