package github.workflow.run.script_injection_test

import data.github.workflow.run.script_injection as policy

title := "github.event.issue.title"

cases := {
	"a title": {"want": {title}},
	"a number": {"refs": ["github.event.number"], "want": set()},
	"the first of two": {"refs": [title, "github.event.issue.body"], "want": {"github.event.issue.body"}},
	"in JSON, in a quoted heredoc": {"transforms": ["json"], "quoted_heredoc": true, "want": set()},
	"with characters replaced": {"transforms": ["replaced"], "want": set()},
	"in JSON": {"transforms": ["json"], "want": {title}},
	"in a quoted heredoc": {"quoted_heredoc": true, "want": {title}},
	"a branch, with no pull request": {"refs": ["github.head_ref"], "events": ["push"], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"lines": [line(tc)], "events": {"ci.yml": object.get(tc, "events", ["issues"])}}
	{ref | some f in found; some ref in f.refs; contains(f.message, $"`{ref}`")} == tc.want
}

test_finding if {
	found := policy.deny with input as {"lines": [line({})], "events": {}}
	found == {{
		"code": "GH-WORKFLOW-RUN-1",
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"refs": {title},
		"conditions": set(),
		"message": concat("", [
			"`${{ env.T }}`, which can hold the text of `github.event.issue.title`, is put in the script as code, ",
			"so whoever writes its text can run commands.",
		]),
	}}
}

line(tc) := {
	"file": "ci.yml",
	"line": 7,
	"job": "build",
	"expressions": [{
		"text": "${{ env.T }}",
		"quoted_heredoc": object.get(tc, "quoted_heredoc", false),
		"sources": [source |
			some ref in object.get(tc, "refs", [title])
			source := {
				"ref": ref,
				"conditions": [],
				"transforms": object.get(tc, "transforms", []),
			}
		],
	}],
}
