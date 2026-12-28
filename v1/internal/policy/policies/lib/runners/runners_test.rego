package lib.runners_test

import data.lib.runners

pattern(prefix, suffix) := {
	"regex": $"^{prefix}.*{suffix}$",
	"prefix": prefix, "suffix": suffix, "literal": false, "variable": false, "github_expression": false,
}

literal(text) := {
	"regex": $"^{text}$",
	"prefix": text, "suffix": text, "literal": true, "variable": false, "github_expression": false,
}

fixed(text) := {"text": text, "match": lower(text), "variable": false, "prefix": lower(text), "suffix": lower(text)}

no_text := "?!"

counter(prefix, suffix) := {
	"text": $"{prefix}<id>{suffix}",
	"match": $"{prefix}<id>{suffix}",
	"variable": true,
	"values": [$"{prefix}{suffix}", $"{prefix}{no_text}{suffix}"],
	"prefix": prefix, "suffix": suffix,
	"digits": $"^{prefix}[0-9]+{suffix}$",
}

run := counter("run-", "")

run_prod := counter("run-", "-prod")

forbids(pattern) := {
	"authorized_runners": [],
	"forbidden_labels": [pattern],
	"forbid_github_or_gitlab_hosted_runners": false,
}

counters := {
	"anything, whatever the number": {"label": run, "forbidden": pattern("run-", ""), "want": "unauthorized"},
	"a number that starts the same": {"label": run, "forbidden": pattern("run-1", ""), "want": "unknowable"},
	"a number that ends the same": {"label": run_prod, "forbidden": pattern("", "1-prod"), "want": "unknowable"},
	"a number, then the text after it": {
		"label": run_prod,
		"forbidden": pattern("run-1-p", "n-12-prod"),
		"want": "unknowable",
	},
	"letters where the number starts": {"label": run, "forbidden": pattern("run-x", ""), "want": ""},
	"letters where the number ends": {"label": run_prod, "forbidden": pattern("", "a-prod"), "want": ""},
	"letters after the number": {"label": run, "forbidden": pattern("run-1x", ""), "want": ""},
	"another start": {"label": run, "forbidden": pattern("x", ""), "want": ""},
	"another end": {"label": run, "forbidden": pattern("", "-gpu"), "want": ""},
	"one number": {"label": run, "forbidden": literal("run-12"), "want": "unknowable"},
	"no number": {"label": run, "forbidden": literal("run-x"), "want": ""},
}

test_counter[name] if {
	some name, tc in counters
	request := {"labels": [tc.label], "written": [], "matrix": {}}
	found := runners.verdicts([request], forbids(tc.forbidden), {"known": false})
	concat("", [verdict.outcome | some verdict in found]) == tc.want
}

hosted := {"known": true, "runner": "a hosted runner", "labels": [pattern("ubuntu-", ""), pattern("macos-", "")]}

no_hosted := {
	"authorized_runners": [],
	"forbidden_labels": [],
	"forbid_github_or_gitlab_hosted_runners": true,
}

requests := {
	"a label that differs in case only": {
		"request": {"labels": [fixed("Big-GPU")], "written": []},
		"config": forbids(pattern("", "-gpu")),
		"want": ["unauthorized", "and `Big-GPU` is a forbidden label"],
	},
	"the text the labels were split from": {
		"request": {"labels": [fixed("a=1"), fixed("b=2")], "written": [fixed("a=1/b=2")]},
		"config": forbids(pattern("a=1/", "")),
		"want": ["unauthorized", "and `a=1/b=2` is a forbidden label"],
	},
	"each label is one of a hosted runner": {
		"request": {"labels": [fixed("ubuntu-24.04"), fixed("macos-15")], "written": []},
		"config": no_hosted,
		"want": ["unauthorized", "which a hosted runner can pick up"],
	},
	"a runner group is never hosted": {
		"request": {"labels": [fixed("ubuntu-24.04")], "written": [], "group": fixed("g")},
		"config": no_hosted,
		"want": [],
	},
}

test_request[name] if {
	some name, tc in requests
	found := runners.verdicts([object.union(tc.request, {"matrix": {}})], tc.config, hosted)
	[part | some verdict in found; some part in [verdict.outcome, verdict.reason]] == tc.want
}

corp_group := {"labels": [], "group": literal("corp")}

entries := {
	"the group": {"entry": corp_group, "group": "Corp", "labels": [], "want": []},
	"another group": {"entry": corp_group, "group": "x", "labels": ["corp"], "want": ["unauthorized"]},
	"no group": {"entry": corp_group, "group": "", "labels": ["corp"], "want": ["unauthorized"]},
	"the group and a label": {
		"entry": {"labels": [literal("linux")], "group": literal("corp")},
		"group": "corp", "labels": ["linux", "x64"], "want": [],
	},
	"the group without the label": {
		"entry": {"labels": [literal("linux")], "group": literal("corp")},
		"group": "corp", "labels": [], "want": ["unauthorized"],
	},
	"a label, in any group": {"entry": {"labels": [literal("linux")]}, "group": "x", "labels": ["linux"], "want": []},
	"nothing": {"entry": {"labels": []}, "group": "x", "labels": ["linux"], "want": ["unauthorized"]},
}

test_entry[name] if {
	some name, tc in entries
	groups := {key: fixed(tc[key]) | some key in ["group", "none"]; tc[key] != ""}
	request := object.union({"labels": [fixed(label) | some label in tc.labels], "written": [], "matrix": {}}, groups)
	config := object.union(no_hosted, {"authorized_runners": [tc.entry], "forbid_github_or_gitlab_hosted_runners": false})
	found := runners.verdicts([request], config, {"known": false})
	[verdict.outcome | some verdict in found] == tc.want
}

messages := {
	"every job, one label": {
		"request": {"labels": [fixed("a")], "matrix": {}},
		"capability": {},
		"want": "Job `build` asks for the runner label `a`, for a reason.",
	},
	"a capability, a matrix and two labels": {
		"request": {"labels": [fixed("a"), fixed("b")], "matrix": {"os": "a", "arch": "x"}},
		"capability": {"name": "deploy", "tool": "helm"},
		"want": concat("", [
			"Job `build` has the capability `deploy` (`helm`) and in the matrix combination `arch=x`, `os=a` ",
			"asks for the runner labels `a`, `b`, for a reason.",
		]),
	},
	"a group": {
		"request": {"labels": [], "group": fixed("g"), "matrix": {}},
		"capability": {},
		"want": "Job `build` asks for the runner group `g`, for a reason.",
	},
	"a group and a label": {
		"request": {"labels": [fixed("a")], "group": fixed("g"), "matrix": {}},
		"capability": {},
		"want": "Job `build` asks for the runner group `g` with the label `a`, for a reason.",
	},
	"nothing": {
		"request": {"labels": [], "matrix": {}},
		"capability": {},
		"want": "Job `build` asks for no runner tag, for a reason.",
	},
}

build := {"name": "build", "file": "ci.yml", "line": 3}

test_finding[name] if {
	some name, tc in messages
	verdict := {"outcome": "unauthorized", "request": tc.request, "reason": "for a reason"}
	runners.finding({"unauthorized": "X-1"}, build, tc.capability, verdict) == {
		"code": "X-1", "file": "ci.yml", "line": 3, "job": "build", "message": tc.want,
	}
}
