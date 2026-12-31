# METADATA
# title: What the attack paths of GitHub share
# description: |
#   Who can start a job, what may stop them, and what the job holds. A
#   condition excludes an event when it is false for a stranger. A job also
#   waits for the conditions and the environments of the jobs it needs.
package lib.attack.github

import data.lib.github

# METADATA
# description: What a stranger does to start each event, for the title and for the entry.
opens := {
	"issues": {"does": "opens an issue", "can": "open an issue"},
	"issue_comment": {"does": "writes a comment", "can": "write a comment"},
	"discussion": {"does": "opens a discussion", "can": "open a discussion"},
	"discussion_comment": {"does": "writes a comment", "can": "write a comment"},
	"pull_request_target": {"does": "opens a pull request", "can": "open a pull request"},
	"workflow_run": {"does": "opens a pull request", "can": "open a pull request"},
}

# METADATA
# description: A stranger can start the job with this event, and no condition is false for them.
starts(job, event) if {
	not disabled(job.state)
	opens[event.name]
	_from_outside(event)
	github.passes(event.key, job.conditions)
}

_from_outside(event) if event.name != "workflow_run"

_from_outside(event) if {
	event.upstream.event in _before
	not disabled(event.upstream.state)
}

_before := {"pull_request"} | (object.keys(opens) - {"workflow_run"})

# METADATA
# description: The run comes after the run of a pull request.
after_pull_request(name) if name in {"pull_request", "pull_request_target"}

_opening(event) := opens[event.name] if {
	event.name != "workflow_run"
} else := object.get(opens, event.upstream.event, opens.workflow_run)

# METADATA
# description: The first step of a path.
entry(event) := {
	"kind": "entry",
	"file": event.file,
	"line": event.line,
	"text": $"anyone can {_opening(event).can}",
}

# METADATA
# description: |
#   The first steps of a path: what a stranger does, then the step that sends
#   one of these references to the file that uses it, when none is written there.
arrives(event, texts, refs) := array.concat([entry(event)], _sent(texts, refs))

_sent(texts, refs) := [link] if {
	first := min({text.via | some text in texts; text.ref in refs})
	link := {
		"kind": "link",
		"file": first[0].file,
		"line": first[0].line,
		"text": "what they control is passed on here",
	}
} else := []

# METADATA
# description: What stops a stranger, or might.
barriers(job, event) := array.flatten([
	guards(job, job.conditions, event.key),
	[barrier(job.file, job.line, text) |
		some text in array.flatten([
			_member_only(event.name, event.types),
			_member_only(event.upstream.event, event.upstream.types),
			_first_time_approval(event.upstream.event),
		])
	],
	[barrier(environment.file, environment.line, text) |
		some environment in job.environments
		environment.event == event.key
		text := _approval(environment)
	],
])

# METADATA
# description: The conditions that may stop a stranger, except the ones that are always true for this event.
guards(at, conditions, key) := [barrier(at.file, at.line, text) |
	some condition in conditions
	not key in condition.always
	_guards(condition.text)
	text := $"it only runs when `{condition.text}`"
]

# METADATA
# description: One barrier, at its line.
barrier(file, line, text) := {"kind": "barrier", "file": file, "line": line, "text": text}

_guards(text) if {
	left := regex.replace(regex.replace(text, concat("|", _open_to_strangers), ""), `'[^']*'`, "''")
	some guard in _who
	regex.match(guard, left)
}

_guards(text) if {
	actions := {found[1] | some found in regex.find_all_string_submatch_n(`(?i)event\.action\s*==\s*'(\w+)'`, text, -1)}
	actions != set()
	actions - _member_types == set()
}

_open_to_strangers := {
	`[\w.]*author_association\s*!=\s*'(MEMBER|OWNER|COLLABORATOR)'`,
	`!\s*[\w.]+\.merged\b|[\w.]+\.merged\s*(!=\s*true|==\s*false)\b`,
	`(?i)!\s*contains\([^()]*\)`,
	`[\w.]*(actor|login|event\.action)\s*!=\s*'[^']*'`,
	`[\w.]*(actor_id|(sender|user)\.id)\s*!=\s*('[^']*'|\d+)`,
}

_who := {
	`(?i)label|author_association|actor(_id)?\b|\.login\b|\b(sender|user)\.id\b|\.merged\b|assignee`,
	`(?i)(steps|needs)\.\S*(perm|auth|allow|member|trust|approv|admin|access|collab|maintain|polic|privileg)`,
}

_member_only(event, types) := [$"only a member can do this: {concat(", ", types)}"] if {
	types != []
	every type in types {
		_by_member(event, type)
	}
} else := []

_by_member(_, type) if type in _member_types

_by_member(event, "deleted") if not endswith(event, "comment")

_first_time_approval(name) := ["GitHub asks a member to approve the first run of a new contributor"] if {
	name == "pull_request"
} else := []

_member_types := {
	"labeled", "unlabeled", "assigned", "unassigned", "milestoned", "demilestoned",
	"pinned", "unpinned", "locked", "unlocked", "transferred", "review_requested",
	"review_request_removed", "auto_merge_enabled", "auto_merge_disabled", "enqueued",
}

_approval(environment) := $"the environment `{environment.name}` asks for an approval first" if {
	some rule in environment.rules
	not rule in {"branch_policy", "wait_timer"}
} else := $"the workflow `{environment.unread}` isn't read, and may ask for an approval first" if {
	environment.unread != ""
} else := $"the environment `{environment.name}` may ask for an approval first" if {
	not environment.known
}

# METADATA
# description: What the job holds that is worth reaching.
goals(job) := array.concat(
	[{"name": name, "whole": secret.name == "*", "step": step} |
		some secret in job.secrets
		name := object.get({"*": "every secret of the repository"}, secret.name, secret.name)
		step := _goal(secret, $"the job holds `{name}`", data.lib.attack.techniques.steal_secret)
	],
	[{"does": does, "whole": permission.scope in {"*", "contents"}, "step": step} |
		some permission in job.permissions
		permission.level == "write"
		[does, technique] := _allows[permission.scope]
		step := _goal(permission, $"the job can {does}", technique)
	],
)

_goal(at, text, technique) := {
	"kind": "goal",
	"file": at.file,
	"line": at.line,
	"text": text,
	"technique": technique,
}

_allows := {
	"*": ["write to the repository", data.lib.attack.techniques.tamper],
	"contents": ["write to the repository", data.lib.attack.techniques.tamper],
	"packages": ["publish packages", data.lib.attack.techniques.tamper],
	"id-token": ["get the cloud access of the repository", data.lib.attack.techniques.steal_token],
}

# METADATA
# description: |
#   What a job holds, as numbers that sort the job that reaches the most
#   first, as the score counts it: the whole repository, then every secret,
#   then the number of goals.
rank(goals) := [0 - count({true | whole(goals)}), 0 - count(every_secret), 0 - count(texts)] if {
	every_secret := {true | some goal in goals; goal.whole; goal.name}
	texts := {goal.step.text | some goal in goals}
}

# METADATA
# scope: document
# description: Whether the goals give the whole repository, and not only some secrets.
default whole(_) := false

whole(goals) if {
	some goal in goals
	goal.whole
}

# METADATA
# description: The title of a path, from what a stranger does to what they reach.
title(event, reached) := $"Anyone who {_opening(event).does} can {reach(reached)}"

# METADATA
# description: What somebody can do once they reach these goals.
reach(goals) := $"use {data.lib.attack.listed(names)}" if {
	names := sort({goal.name | some goal in goals})
	names != []
} else := goals[0].does

# METADATA
# description: The workflow is turned off, so it never runs.
disabled(state) if startswith(state, "disabled")
