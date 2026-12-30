# METADATA
# title: What the attack paths of GitHub share
# description: |
#   Who can start a job, what may stop them, and what the job holds. A
#   condition excludes an event when it is false for a stranger. A job also
#   waits for the conditions and the environments of the jobs it needs.
package lib.attack.github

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
	not startswith(job.state, "disabled")
	opens[event.name]
	_from_outside(event)
	passes(event.name, job.conditions)
}

# METADATA
# description: No condition is false for a stranger who starts this event.
passes(name, conditions) if every condition in conditions {
	not name in condition.excludes
}

_from_outside(event) if event.name != "workflow_run"

_from_outside(event) if {
	some upstream in event.upstream
	upstream in {"pull_request", "pull_request_target"}
}

# METADATA
# description: The first step of a path.
entry(event) := {
	"kind": "entry",
	"file": event.file,
	"line": event.line,
	"text": $"anyone can {opens[event.name].can}",
}

# METADATA
# description: What stops a stranger, or might.
barriers(job, event) := array.flatten([
	guards(job.file, job.line, job.conditions),
	[barrier(job.file, job.line, text) |
		some text in array.flatten([
			_member_only(event.types),
			_first_time_approval(event),
		])
	],
	[barrier(environment.file, environment.line, text) |
		some environment in job.environments
		environment.event == event.name
		text := _approval(environment)
	],
])

# METADATA
# description: The conditions that may stop a stranger.
guards(file, line, conditions) := [barrier(file, line, text) |
	some condition in conditions
	_guards(condition.text)
	text := $"it only runs when `{condition.text}`"
]

# METADATA
# description: One barrier, at its line.
barrier(file, line, text) := {"kind": "barrier", "file": file, "line": line, "text": text}

_guards(text) if {
	left := regex.replace(text, _open_to_strangers, "")
	some guard in _who
	regex.match(guard, left)
}

_open_to_strangers := `(?i)!\s*contains\([^()]*\)|[\w.]*(actor|login)\s*!=\s*'[^']*'`

_who := {
	`(?i)label|author_association|actor\b|\.login\b|\.merged\b|assignee`,
	`(?i)(steps|needs)\.\S*(perm|auth|allow|member|trust|approv|admin|access|collab|maintain|polic|privileg)`,
}

_member_only(types) := [$"only a member can do this: {concat(", ", types)}"] if {
	types != []
	every type in types {
		type in _member_types
	}
} else := []

_first_time_approval(event) := ["GitHub asks a member to approve the first run of a new contributor"] if {
	event.name == "workflow_run"
	not "pull_request_target" in event.upstream
} else := []

_member_types := {
	"labeled", "unlabeled", "assigned", "unassigned", "milestoned", "demilestoned",
	"pinned", "unpinned", "locked", "unlocked", "transferred", "review_requested",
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
targets(job) := array.concat(
	[{"name": name, "step": step} |
		some secret in job.secrets
		name := object.get({"*": "every secret of the repository"}, secret.name, secret.name)
		step := {"kind": "target", "file": secret.file, "line": secret.line, "text": $"the job holds `{name}`"}
	],
	[{"does": does, "step": step} |
		some permission in job.permissions
		permission.level == "write"
		does := _allows[permission.scope]
		step := {"kind": "target", "file": permission.file, "line": permission.line, "text": $"the job can {does}"}
	],
)

_allows := {
	"*": "write to the repository",
	"contents": "write to the repository",
	"packages": "publish packages",
	"id-token": "get the cloud access of the repository",
}

# METADATA
# description: The title of a path, from what a stranger does to what they reach.
title(name, reached) := $"Anyone who {opens[name].does} can use {data.lib.attack.listed(names)}" if {
	names := [target.name | some target in reached]
	names != []
} else := $"Anyone who {opens[name].does} can {reached[0].does}"
