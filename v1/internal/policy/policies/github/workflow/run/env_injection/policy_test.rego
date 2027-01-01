package github.workflow.run.env_injection_test

import data.github.workflow.run.env_injection as policy

cases := {
	"an inlined title": {"inlined": true, "ref": "github.event.issue.title", "found": true},
	"an inlined title, to the PATH": {
		"target": "GITHUB_PATH",
		"inlined": true,
		"ref": "github.event.issue.title",
		"found": true,
	},
	"an inlined title in JSON": {
		"inlined": true,
		"transforms": ["json"],
		"ref": "github.event.issue.title",
		"found": false,
	},
	"a title in a variable": {"ref": "github.event.issue.title", "found": false},
	"a title in a variable, to the PATH": {"target": "GITHUB_PATH", "ref": "github.event.issue.title", "found": true},
	"a body in a variable": {"ref": "github.event.issue.body", "found": true},
	"a body in a variable, in JSON": {"transforms": ["json"], "ref": "github.event.issue.body", "found": false},
	"a body in base64": {"transforms": ["base64"], "ref": "github.event.issue.body", "found": false},
	"a body with its line breaks replaced": {"transforms": ["one_line"], "ref": "github.event.issue.body", "found": false},
	"a body with other characters replaced": {"transforms": ["replaced"], "ref": "github.event.issue.body", "found": true},
	"a body between random delimiters": {
		"transforms": ["randomly_delimited"],
		"ref": "github.event.issue.body",
		"found": false,
	},
	"a title on one line, to the PATH": {
		"target": "GITHUB_PATH",
		"transforms": ["one_line"],
		"ref": "github.event.issue.title",
		"found": true,
	},
	"an inlined body in base64": {
		"inlined": true,
		"transforms": ["base64"],
		"ref": "github.event.issue.body",
		"found": true,
	},
	"a branch, with no pull request": {
		"target": "GITHUB_PATH",
		"events": ["push"],
		"ref": "github.head_ref",
		"found": false,
	},
	"a number": {"target": "GITHUB_PATH", "inlined": true, "ref": "github.event.number", "found": false},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"writes": [write(tc)]}
	{ref | some f in found; some ref in {text.ref | some text in f.texts}} == {tc.ref | tc.found}
}

test_finding if {
	found := policy.deny with input as {
		"writes": [
			write({"ref": "github.event.issue.body"}),
			object.union(write({"ref": "github.head_ref", "target": "GITHUB_PATH"}), {"line": 8}),
		],
	}
	{[f.code, f.file, f.line, f.job, f.message] | some f in found} == {
		["GH-WORKFLOW-RUN-2", "ci.yml", 7, "build", concat("", [
			"The script writes `$V`, which can hold the text of `github.event.issue.body`, to `$GITHUB_ENV`, ",
			"so whoever writes its text can change the variables of the next steps.",
		])],
		["GH-WORKFLOW-RUN-2", "ci.yml", 8, "build", concat("", [
			"The script writes `$V`, which can hold the text of `github.head_ref`, to `$GITHUB_PATH`, ",
			"so whoever writes its text can change the `PATH` of the next steps.",
		])],
	}
}

write(tc) := {
	"file": "ci.yml",
	"line": 7,
	"job": "build",
	"target": object.get(tc, "target", "GITHUB_ENV"),
	"values": [{
		"text": "$V",
		"inlined": object.get(tc, "inlined", false),
		"sources": [{
			"ref": tc.ref,
			"conditions": [],
			"transforms": object.get(tc, "transforms", []),
			"events": object.get(tc, "events", []),
		}],
	}],
}
