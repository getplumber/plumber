# METADATA
# title: The fields of an event that an outsider writes
# description: |
#   A title, a body, a commit message or the name of a branch is text that
#   the author of a pull request, an issue or a comment chooses. A number, a
#   SHA or a login isn't, since it can't hold a shell character. The default
#   branch counts for a fork only. A field of a pull request is empty when no
#   event of the file carries one, and workflow_call can carry any event of
#   its caller. Starting workflow_dispatch or repository_dispatch takes write
#   access, so what they carry isn't an outsider's, except the pull request, the
#   issue or the comment that a payload can copy. An object of the event in
#   JSON, or the event itself, holds the fields that the events of the file
#   give it.
package github.workflow.run.free_text

import data.lib.github

_fields := {
	`(?i)^github\.head_ref$`,
	`(?i)^github\.event\..+\.(title|body|message|description|homepage)\b`,
	`(?i)^github\.event\..+\.head\.(ref|label)\b`,
	`(?i)^github\.event\..*head_branch\b`,
	`(?i)^github\.event\..*(head\.repo|head_repository)\.default_branch\b`,
	`(?i)^github\.event\..*(author|committer)\.(name|email)\b`,
	`(?i)^github\.event\..*page_name\b`,
	`(?i)^github\.event\.workflow_run\.display_title\b`,
}

# METADATA
# description: Whether the reference is text that an outsider writes, on one of the events.
written_by_outsiders(ref, events) if {
	not _empty(ref, events)
	not regex.match(_from_members, ref)
	some field in _fields
	regex.match(field, ref)
}

# METADATA
# description: The texts of outsiders that a source holds, itself or a field of the object it is.
texts(source) := {source.ref} if {
	written_by_outsiders(source.ref, source.events)
} else := {field |
	parent := lower(trim_suffix(source.ref, ".*"))
	some event in _carriers(source.events)
	some field in _carried[event]
	startswith(field, $"{parent}.")
	_printed(source, trim_prefix(field, $"{parent}."))
}

_printed(source, _) if {
	"json" in source.transforms
	not "extracted" in source.transforms
}

_printed(source, name) if {
	endswith(source.ref, ".*")
	not contains(name, ".")
}

_carriers(events) := events if {
	events != []
	not "workflow_call" in events
} else := object.keys(_carried)

_issue := {"github.event.issue.title", "github.event.issue.body"}

_discussion := {"github.event.discussion.title", "github.event.discussion.body"}

_comment := {"github.event.comment.body"}

_pull_request := {
	"github.head_ref",
	"github.event.pull_request.title",
	"github.event.pull_request.body",
	"github.event.pull_request.head.ref",
	"github.event.pull_request.head.label",
	"github.event.pull_request.head.repo.default_branch",
	"github.event.pull_request.head.repo.description",
	"github.event.pull_request.head.repo.homepage",
}

_commit(at) := {$"{at}.{field}" |
	some field in {"message", "author.name", "author.email", "committer.name", "committer.email"}
}

_carried := {
	"check_run": {"github.event.check_run.check_suite.head_branch"},
	"check_suite": ({"github.event.check_suite.head_branch"} | _commit("github.event.check_suite.head_commit")),
	"discussion": _discussion,
	"discussion_comment": (_discussion | _comment),
	"fork": {"github.event.forkee.description"},
	"gollum": {"github.event.pages.*.page_name", "github.event.pages.*.title"},
	"issue_comment": (_issue | _comment),
	"issues": _issue,
	"merge_group": _commit("github.event.merge_group.head_commit"),
	"pull_request": _pull_request,
	"pull_request_review": (_pull_request | {"github.event.review.body"}),
	"pull_request_review_comment": (_pull_request | _comment),
	"pull_request_target": _pull_request,
	"push": (_commit("github.event.head_commit") | _commit("github.event.commits.*")),
	"status": _commit("github.event.commit.commit"),
	"workflow_run": ({
		"github.event.workflow_run.display_title",
		"github.event.workflow_run.head_branch",
		"github.event.workflow_run.head_repository.description",
	} | _commit("github.event.workflow_run.head_commit")),
}

_from_members := `(?i)^github\.event\.(inputs\.|client_payload\.[^.]+$)`

_empty(ref, events) if {
	regex.match(`(?i)^github\.(head_ref$|event\.pull_request\.)`, ref)
	not _has_pull_request(events)
}

_has_pull_request(events) if {
	some event in _carriers(events)
	"github.head_ref" in _carried[event]
}

# METADATA
# description: Whether the text can have several lines.
several_lines(ref) if regex.match(`(?i)^github\.event\..+\.(body|message)\b`, ref)

# METADATA
# description: The value as the script has it, with the field it can hold when it is another one.
described(value) := $"`{value.text}`" if {
	contains(value.text, value.ref)
} else := $"`{value.text}`, which can hold the text of `{value.ref}`{github.sent_from(github.via(value))},"
