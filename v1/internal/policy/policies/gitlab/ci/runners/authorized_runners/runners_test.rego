package gitlab.ci.runners.authorized_runners_test

import data.gitlab.ci.runners.authorized_runners as policy

job_of(host, config, tags) := {
	"host": host,
	"jobs": [job("j", [request(tags, {})], {})],
	"scripts": {},
	"config": config,
}

before_the_reason := "^Job `j` asks for (no runner tag|the runner labels? (`[^`]*`(, )?)+), "

reason(message) := trim_suffix(regex.replace(message, before_the_reason, ""), ".")

satisfies_none := "which satisfies no authorized runner"

variables_decide := "whose expressions decide whether it is an authorized runner"

on_hosted := "which a GitLab.com hosted runner can pick up"

could_be_hosted := "which a GitLab.com hosted runner could pick up depending on its expressions"

corp := settings([["corp", "linux"]], ["*-gpu"], false)

hosted := settings([], [], true)

unusable := {"prefix": "", "suffix": "", "literal": false, "variable": false}

verdicts := {
	"authorized": {"config": corp, "tags": ["corp", "linux", "x"], "want": set()},
	"one tag of two": {"config": corp, "tags": ["corp"], "want": {["GL-CI-RUNNERS-1", satisfies_none]}},
	"the second entry": {"config": settings([["corp", "linux"], ["mac"]], [], false), "tags": ["mac"], "want": set()},
	"untagged, nothing authorized": {"config": corp, "tags": [], "want": {["GL-CI-RUNNERS-1", satisfies_none]}},
	"forbidden": {
		"config": corp,
		"tags": ["corp", "linux", "big-gpu"],
		"want": {["GL-CI-RUNNERS-1", "and `big-gpu` is a forbidden label"]},
	},
	"the first forbidden pattern names the tag": {
		"config": settings([], ["a", "gpu"], false),
		"tags": ["gpu", "a"],
		"want": {["GL-CI-RUNNERS-1", "and `a` is a forbidden label"]},
	},
	"tags keep their case": {"config": corp, "tags": ["Corp", "Linux"], "want": {["GL-CI-RUNNERS-1", satisfies_none]}},
	"untagged": {"config": hosted, "tags": [], "want": {["GL-CI-RUNNERS-1", on_hosted]}},
	"a hosted tag": {"config": hosted, "tags": ["saas-linux-small-amd64"], "want": {["GL-CI-RUNNERS-1", on_hosted]}},
	"two hosted tags": {"config": hosted, "tags": ["saas-linux", "saas-x"], "want": {["GL-CI-RUNNERS-1", on_hosted]}},
	"a hosted tag next to a self-managed one": {
		"config": hosted,
		"tags": ["saas-linux-small-amd64", "corp"],
		"want": set(),
	},
	"hosted even when an entry authorizes it": {
		"config": settings([["saas-*"]], [], true),
		"tags": ["saas-linux-small-amd64"],
		"want": {["GL-CI-RUNNERS-1", on_hosted]},
	},
	"hosted runners allowed": {"config": settings([["saas-*"]], [], false), "tags": ["saas-x"], "want": set()},
	"a variable tag could be hosted": {"config": hosted, "tags": ["$X"], "want": {["GL-CI-RUNNERS-2", could_be_hosted]}},
	"a percent variable could be hosted": {
		"config": hosted,
		"tags": ["%RUNNER%"],
		"want": {["GL-CI-RUNNERS-2", could_be_hosted]},
	},
	"a hosted tag and a variable": {
		"config": hosted,
		"tags": ["saas-x", "$X"],
		"want": {["GL-CI-RUNNERS-2", could_be_hosted]},
	},
	"a variable after the hosted prefix": {
		"config": hosted, "tags": ["saas-$X"],
		"want": {["GL-CI-RUNNERS-1", on_hosted]},
	},
	"a variable tag that can't be hosted": {"config": hosted, "tags": ["corp-$POOL"], "want": set()},
	"a variable pattern authorizes that variable as written": {
		"config": settings([["$RUNNER"]], [], false),
		"tags": ["$RUNNER"],
		"want": set(),
	},
	"a braced variable pattern authorizes that variable as written": {
		"config": settings([["${RUNNER}"]], [], false),
		"tags": ["${RUNNER}"],
		"want": set(),
	},
	"a variable pattern could authorize another variable": {
		"config": settings([["$RUNNER"]], [], false),
		"tags": ["$OTHER"],
		"want": {["GL-CI-RUNNERS-2", variables_decide]},
	},
	"a variable could hold a forbidden label that is a variable": {
		"config": settings([], ["$SHARED_POOL"], false),
		"tags": ["$POOL"],
		"want": {["GL-CI-RUNNERS-2", "and `$POOL` could hold a forbidden label"]},
	},
	"a pattern with a GitHub expression only matches it as written": {
		"config": settings([], ["${{ matrix.os }}"], false),
		"tags": ["$POOL"],
		"want": set(),
	},
	"a wildcard authorizes any variable": {"config": settings([["*"]], [], false), "tags": ["$X"], "want": set()},
	"a wildcard doesn't match the text of a variable": {
		"config": settings([["*corp*"]], [], false),
		"tags": ["$CORP_RUNNER"],
		"want": {["GL-CI-RUNNERS-2", variables_decide]},
	},
	"a label forbidden whatever the variable": {
		"config": settings([], ["x-*"], false),
		"tags": ["x-$X"],
		"want": {["GL-CI-RUNNERS-1", "and `x-$X` is a forbidden label"]},
	},
	"one pattern of an entry stays open": {
		"config": settings([["corp", "linux"]], [], false),
		"tags": ["corp", "l$X"],
		"want": {["GL-CI-RUNNERS-2", variables_decide]},
	},
	"one pattern of an entry can't be met": {
		"config": settings([["corp", "linux"]], [], false),
		"tags": ["corp", "w$X"],
		"want": {["GL-CI-RUNNERS-1", satisfies_none]},
	},
	"a variable could hold a forbidden label": {
		"config": settings([], ["*gpu*"], false),
		"tags": ["$USE_GPU"],
		"want": {["GL-CI-RUNNERS-2", "and `$USE_GPU` could hold a forbidden label"]},
	},
	"a forbidden label beats a could-be-hosted one": {
		"config": settings([], ["gpu"], true),
		"tags": ["$X", "gpu"],
		"want": {["GL-CI-RUNNERS-1", "and `gpu` is a forbidden label"]},
	},
	"the first unknown reason stays": {
		"config": settings([], ["*-gpu"], true),
		"tags": ["$X"],
		"want": {["GL-CI-RUNNERS-2", "and `$X` could hold a forbidden label"]},
	},
	"authorized with an unknown": {
		"config": settings([["corp"]], ["*-gpu"], false),
		"tags": ["corp", "$X"],
		"want": {["GL-CI-RUNNERS-2", "and `$X` could hold a forbidden label"]},
	},
	"no entry beats a possible forbidden label": {
		"config": settings([["corp"]], ["x-*-gpu"], false),
		"tags": ["x-$X"],
		"want": {["GL-CI-RUNNERS-1", satisfies_none]},
	},
	"a pattern that isn't a glob drops its entry": {
		"config": object.union(corp, {"authorized_runners": [{"labels": [pattern("linux"), unusable]}]}),
		"tags": ["linux"],
		"want": {["GL-CI-RUNNERS-1", satisfies_none]},
	},
	"an entry with no label": {
		"config": settings([[]], [], false),
		"tags": ["linux"],
		"want": {["GL-CI-RUNNERS-1", satisfies_none]},
	},
	"a forbidden pattern that isn't a glob": {
		"config": object.union(corp, {"authorized_runners": [], "forbidden_labels": [unusable]}),
		"tags": ["$X"],
		"want": set(),
	},
	"nothing to check": {"config": settings([], [], false), "tags": ["x"], "want": set()},
}

test_verdict[name] if {
	some name, tc in verdicts
	found := policy.deny with input as job_of("gitlab.com", tc.config, tc.tags)
	{[f.code, reason(f.message)] | some f in found} == tc.want
}

test_hosted_runners_are_those_of_gitlab_com[host] if {
	some host in ["gitlab.example.com", ""]
	every tags in [[], ["saas-x"], ["$X"]] {
		policy.deny == set() with input as job_of(host, hosted, tags)
	}
}

escaped := {
	"regex": `(?s)^corp\*$`,
	"prefix": "corp", "suffix": "", "literal": false, "variable": false,
}

possible := [
	["saas-linux", pattern("saas-*"), {"GL-CI-RUNNERS-1"}],
	["$OS", pattern("saas-*"), {"GL-CI-RUNNERS-2"}],
	["runs-on=$X", pattern("saas-*"), set()],
	["runs-on=$X", pattern("*-gpu"), {"GL-CI-RUNNERS-2"}],
	["runner-$X-prod", pattern("runner-*-prod"), {"GL-CI-RUNNERS-1"}],
	["runner-$X-prod", pattern("runner-*-staging"), set()],
	["runner-$X-prod", pattern("runner-12-prod"), {"GL-CI-RUNNERS-2"}],
	["runner-$X-prod", pattern("runner-prod"), set()],
	["pool-$P", pattern("corp"), set()],
	["$P", pattern("corp"), {"GL-CI-RUNNERS-2"}],
	["$P", pattern("$Q*"), {"GL-CI-RUNNERS-2"}],
	["$P", escaped, {"GL-CI-RUNNERS-2"}],
	["a$P-b$Q-c", pattern("a1-b2-c"), {"GL-CI-RUNNERS-2"}],
	["a$P-b$Q-c", pattern("a1-b2-d"), set()],
]

test_possible[title] if {
	some [text, forbidden, want] in possible
	title := $"{text} {forbidden}"
	config := object.union(settings([], [], false), {"forbidden_labels": [forbidden]})
	found := policy.deny with input as job_of("", config, [text])
	{f.code | some f in found} == want
}
