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
