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
#   issue or the comment that a payload can copy.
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

_from_members := `(?i)^github\.event\.(inputs\.|client_payload\.[^.]+$)`

_with_pull_request := {
	"pull_request",
	"pull_request_target",
	"pull_request_review",
	"pull_request_review_comment",
	"workflow_call",
}

_empty(ref, events) if {
	regex.match(`(?i)^github\.(head_ref$|event\.pull_request\.)`, ref)
	not _has_pull_request(events)
	some _ in events
}

_has_pull_request(events) if {
	some event in events
	event in _with_pull_request
}

# METADATA
# description: Whether the text can have several lines.
several_lines(ref) if regex.match(`(?i)^github\.event\..+\.(body|message)\b`, ref)

# METADATA
# description: The value as the script has it, with the field it can hold when it is another one.
described(value) := $"`{value.text}`" if {
	contains(value.text, value.ref)
} else := $"`{value.text}`, which can hold the text of `{value.ref}`{github.sent_from(github.via(value))},"
