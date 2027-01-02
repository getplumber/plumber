package github.workflow.run.script_injection_test

import data.github.workflow.run.script_injection as policy

title := "github.event.issue.title"

cases := {
	"a title": {"want": {title}},
	"a number": {"refs": ["github.event.number"], "want": set()},
	"the first of two": {"refs": [title, "github.event.issue.body"], "want": {"github.event.issue.body"}},
	"in JSON, in a quoted heredoc": {"transforms": ["json"], "safe_as": ["json"], "want": set()},
	"with characters replaced": {"transforms": ["replaced"], "want": set()},
	"in JSON with text around it, in JavaScript": {"transforms": ["json"], "safe_as": ["json_literal"], "want": {title}},
	"in JSON": {"transforms": ["json"], "want": {title}},
	"in a quoted heredoc": {"safe_as": ["json"], "want": {title}},
	"the whole event": {"refs": ["github.event"], "transforms": ["json"], "want": {"github.event.issue.body"}},
	"the whole event, in JavaScript": {
		"refs": ["github.event"],
		"transforms": ["json", "json_literal"],
		"safe_as": ["json_literal"],
		"want": set(),
	},
	"a branch, with no pull request": {"refs": ["github.head_ref"], "events": ["push"], "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"lines": [line(tc)]}
	{ref | some f in found; some ref in {text.ref | some text in f.texts}; contains(f.message, $"`{ref}`")} == tc.want
}

sent_by(facts) := {"file": "a/action.yml", "line": 7, "job": "", "expressions": [{
	"text": "${{ inputs.t }}",
	"safe_as": [],
	"sources": [object.union({"ref": title, "conditions": [], "transforms": [], "events": ["issues"]}, facts)],
}]}

test_sent if {
	via := [{"file": "ci.yml", "line": 3}]
	found := policy.deny with input as {"lines": [sent_by({"via": via})]}
	{f.texts | some f in found} == {{{"ref": title, "via": via, "conditions": []}}}
	some f in found
	contains(f.message, "`github.event.issue.title` sent from ci.yml:3,")
}

test_finding if {
	found := policy.deny with input as {"lines": [line({})]}
	found == {{
		"code": "GH-WORKFLOW-RUN-1",
		"file": "ci.yml",
		"line": 7,
		"job": "build",
		"texts": {{"ref": title, "via": [], "conditions": []}},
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
		"safe_as": object.get(tc, "safe_as", []),
		"sources": [source |
			some ref in object.get(tc, "refs", [title])
			source := {
				"ref": ref,
				"conditions": [],
				"transforms": object.get(tc, "transforms", []),
				"events": object.get(tc, "events", ["issues"]),
			}
		],
	}],
}
