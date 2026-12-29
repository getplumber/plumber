# METADATA
# title: A stranger's text runs in a script
# description: |
#   The input gives each script that a finding says runs an outsider's text,
#   once for each job that runs it, with the events that start the job, its
#   conditions, and what the job holds. A condition excludes an event when it
#   is false for a stranger. A path needs an event that a stranger starts and
#   that carries the text, and something worth reaching: a fork's
#   pull_request run has no secret and a read-only token, so it isn't one.
package github.attack.injected_text

import data.lib.attack

# METADATA
# title: Paths of a stranger's text
# entrypoint: true
# description: For each job, the path with the fewest barriers.
paths contains {
	"grade": attack.grade(barriers),
	"title": $"Anyone who {does} can {_reaches(targets)}",
	"steps": array.flatten([
		_entry(event),
		_link(job.link),
		barriers,
		[target.step | some target in targets],
	]),
} if {
	some job in input.jobs
	targets := _targets(job)
	targets != []
	[_, does, event, barriers] := min({candidate |
		some started in job.events
		every condition in job.conditions {
			not started.name in condition.excludes
		}
		stops := _barriers(job, started)
		candidate := [count(stops), _opens(started, job.link.refs), started, stops]
	})
}

_carries := {
	"issues": {
		"does": "opens an issue",
		"can": "open an issue",
		"text": `(?i)^github\.event\.issue\.`,
	},
	"issue_comment": {
		"does": "writes a comment",
		"can": "write a comment",
		"text": `(?i)^github\.event\.(issue|comment)\.`,
	},
	"discussion": {
		"does": "opens a discussion",
		"can": "open a discussion",
		"text": `(?i)^github\.event\.discussion\.`,
	},
	"discussion_comment": {
		"does": "writes a comment",
		"can": "write a comment",
		"text": `(?i)^github\.event\.(discussion|comment)\.`,
	},
	"pull_request_target": {
		"does": "opens a pull request",
		"can": "open a pull request",
		"text": `(?i)^github\.(head_ref$|event\.pull_request\.)`,
	},
	"workflow_run": {
		"does": "opens a pull request",
		"can": "open a pull request",
		"text": `(?i)^github\.event\.workflow_run\.`,
	},
}

_opens(event, refs) := _carries[event.name].does if {
	_from_outside(event)
	some ref in refs
	regex.match(_carries[event.name].text, ref)
}

_from_outside(event) if event.name != "workflow_run"

_from_outside(event) if {
	some upstream in event.upstream
	upstream in {"pull_request", "pull_request_target"}
}

_entry(event) := {
	"kind": "entry",
	"file": event.file,
	"line": event.line,
	"text": $"anyone can {_carries[event.name].can}",
}

_link(link) := {
	"kind": "link",
	"code": link.code,
	"file": link.file,
	"line": link.line,
	"text": "their text runs as code",
}

_barriers(job, event) := [{"kind": "barrier", "file": job.file, "line": job.line, "text": text} |
	some text in array.flatten([
		[$"it only runs when `{condition.text}`" | some condition in job.conditions; _guards(condition.text)],
		_member_only(event.types),
		_approval(job.environment.value),
		_first_run(event),
	])
]

_guards(text) if {
	left := regex.replace(text, _open_to_strangers, "")
	some guard in _who
	regex.match(guard, left)
}

_open_to_strangers := `(?i)!\s*contains\([^()]*\)|[\w.]*(actor|login)\s*!=\s*'[^']*'`

_who := {
	`(?i)label|author_association|actor\b|\.login\b|\.merged\b|assignee`,
	`(?i)(steps|needs)\.\S*(perm|auth|allow|member|trust|approv|admin|access|collab|maintain)`,
}

_member_only(types) := [$"only a member can do this: {concat(", ", types)}"] if {
	types != []
	every type in types {
		type in _member_types
	}
} else := []

_approval(environment) := [] if {
	environment == ""
} else := [$"the environment `{environment}` may ask for an approval first"]

_first_run(event) := ["GitHub asks a member to approve the first run of a new contributor"] if {
	event.name == "workflow_run"
	not "pull_request_target" in event.upstream
} else := []

_member_types := {
	"labeled", "unlabeled", "assigned", "unassigned", "milestoned", "demilestoned",
	"pinned", "unpinned", "locked", "unlocked", "transferred", "review_requested",
}

_targets(job) := array.concat(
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

_reaches(targets) := $"use {attack.listed(names)}" if {
	names := [target.name | some target in targets]
	names != []
} else := targets[0].does
