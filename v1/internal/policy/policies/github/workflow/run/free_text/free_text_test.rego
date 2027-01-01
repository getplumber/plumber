package github.workflow.run.free_text_test

import data.github.workflow.run.free_text

outsiders := {
	"github.head_ref",
	"GitHub.Head_Ref",
	"github.event.issue.title",
	"github.event.comment.body",
	"github.event.head_commit.message",
	"github.event.commits.*.message",
	"github.event.pull_request.head.ref",
	"github.event.pull_request.head.label",
	"github.event.workflow_run.head_branch",
	"github.event.pull_request.head.repo.default_branch",
	"github.event.workflow_run.head_repository.default_branch",
	"github.event.pull_request.head.repo.description",
	"github.event.pull_request.head.repo.homepage",
	"github.event.head_commit.author.name",
	"github.event.commits.*.committer.email",
	"github.event.pages.*.page_name",
	"github.event.workflow_run.display_title",
	"github.event.client_payload.pull_request.title",
}

others := {
	"github.sha",
	"github.ref_name",
	"github.base_ref",
	"github.event.action",
	"github.event.number",
	"github.event.pull_request.head.sha",
	"github.event.repository.default_branch",
	"github.event.sender.login",
	"steps.a.outputs.title",
	"inputs.title",
	"github.event.inputs.message",
	"github.event.client_payload.message",
}

test_written_by_outsiders[ref] if {
	some ref in outsiders
	free_text.written_by_outsiders(ref, [])
}

test_not_written_by_outsiders[ref] if {
	some ref in others
	not free_text.written_by_outsiders(ref, [])
}

events := {
	"no pull request": {"events": ["push", "schedule"], "written": false},
	"a pull request on another event": {"events": ["pull_request", "push"], "written": true},
	"a called workflow": {"events": ["workflow_call"], "written": true},
	"events that aren't known": {"events": [], "written": true},
}

test_pull_request_fields[name] if {
	some name, tc in events
	every ref in {"github.head_ref", "github.event.pull_request.title"} {
		_written(ref, tc.events) == tc.written
	}
	_written("github.event.head_commit.message", tc.events)
}

_written(ref, on) if free_text.written_by_outsiders(ref, on)

else := false

issue := {"github.event.issue.title", "github.event.issue.body"}

pages := {"github.event.pages.*.page_name", "github.event.pages.*.title"}

review := {"github.event.review.body"}

carriers := {
	"check_run", "check_suite", "discussion", "discussion_comment", "fork", "gollum", "issue_comment", "issues",
	"merge_group", "pull_request", "pull_request_review", "pull_request_review_comment", "pull_request_target",
	"push", "status", "workflow_run",
}

objects := {
	"the event of an issue": {"ref": "github.event", "on": ["issues"], "want": issue},
	"the context": {"ref": "GitHub", "on": ["issue_comment"], "want": (issue | {"github.event.comment.body"})},
	"an object": {"ref": "github.event.comment", "on": ["issue_comment"], "want": {"github.event.comment.body"}},
	"one of a list": {"ref": "github.event.pages.*", "on": ["gollum"], "want": pages},
	"an object with no such text": {"ref": "github.event.repository", "on": ["issues"], "want": set()},
	"a name that starts the same": {"ref": "github.event.iss", "on": ["issues"], "want": set()},
	"an event with no such text": {"ref": "github.event", "on": ["schedule"], "want": set()},
	"a part of the event": {"ref": "github.event", "on": ["issues"], "in": ["json", "extracted"], "want": set()},
	"an object that isn't in JSON": {"ref": "github.event", "on": ["issues"], "in": [], "want": set()},
	"the fields of an object": {"ref": "github.event.issue.*", "on": ["issues"], "in": [], "want": issue},
	"the objects of an event": {"ref": "github.event.*", "on": ["issues"], "in": [], "want": set()},
	"a field": {"ref": "github.event.issue.title", "on": ["issues"], "want": {"github.event.issue.title"}},
	"a called workflow": {"ref": "github.event.review", "on": ["push", "workflow_call"], "want": review},
	"events that aren't known": {"ref": "github.event.review", "on": [], "want": review},
}

test_texts[name] if {
	some name, tc in objects
	free_text.texts({"ref": tc.ref, "events": tc.on, "transforms": object.get(tc, "in", ["json"])}) == tc.want
}

test_texts_are_written_by_outsiders if {
	every event in carriers {
		found := free_text.texts({"ref": "github", "events": [event], "transforms": ["json"]})
		found != set()
		every ref in found {
			free_text.written_by_outsiders(ref, [event])
		}
	}
}

test_several_lines if {
	{ref | some ref in outsiders; free_text.several_lines(ref)} == {
		"github.event.comment.body",
		"github.event.head_commit.message",
		"github.event.commits.*.message",
	}
}

test_described if {
	free_text.described({"text": "${{ github.head_ref }}", "ref": "github.head_ref"}) == "`${{ github.head_ref }}`"
	free_text.described({"text": "$B", "ref": "github.head_ref"}) == "`$B`, which can hold the text of `github.head_ref`,"
}
