package github.attack.dependency_test

import data.github.attack.dependency as policy

commit := "0123456789012345678901234567890123456789"

token := {"name": "TOKEN", "file": "ci.yml", "line": 20}

job := {
	"link": {"code": "GH-WORKFLOW-USES-3", "file": "ci.yml", "line": 8, "refs": ["acme/x@v1"]},
	"check": "pinned_by_sha", "advisories": [], "missing": "",
	"name": "build", "state": "active", "never": false,
	"runners": ["ubuntu-latest"], "container": false,
	"secrets": [token], "permissions": [],
}

categories := {"GHSA-1": ["CWE-506"], "GHSA-2": ["CWE-74"]}

given(jobs) := {"owner": "me", "categories": categories, "jobs": jobs}

running(check, ref) := {"check": check, "link": {"refs": [ref]}}

installing(tool, runners) := {"check": "mutable_remote_code", "missing": tool, "runners": runners}

downloading(action, refs) := {"check": "mutable_remote_code", "link": {"refs": array.concat([action], refs)}}

advised(ref, ids) := {"check": "known_cves", "link": {"refs": [ref]}, "advisories": ids}

grades := {
	"an action that can change": {"job": {}, "want": {"C"}},
	"nothing to reach": {"job": {"secrets": []}, "want": set()},
	"a job that never runs": {"job": {"never": true}, "want": set()},
	"a workflow turned off": {"job": {"state": "disabled_manually"}, "want": set()},
	"an action of the same owner": {"job": running("pinned_by_sha", "Me/x@v1"), "want": set()},
	"an action of GitHub": {"job": running("pinned_by_sha", "actions/cache@v4"), "want": set()},
	"an owner that starts the same": {"job": running("pinned_by_sha", "me-too/x@v1"), "want": {"C"}},
	"an image": {"job": running("forbidden_tags", "node:latest"), "want": {"C"}},
	"an image of the same name on Docker Hub": {"job": running("forbidden_tags", "me/x:1"), "want": {"C"}},
	"an image of the same owner": {"job": running("forbidden_tags", "ghcr.io/me/x:1"), "want": set()},
	"a script": {"job": running("unverified_scripts", "https://get.example.com/i.sh"), "want": {"C"}},
	"a script of the same owner": {
		"job": running("unverified_scripts", "https://raw.githubusercontent.com/me/x/main/i.sh"),
		"want": set(),
	},
	"a script of a commit": {
		"job": running("unverified_scripts", $"https://raw.githubusercontent.com/acme/x/{commit}/i.sh"),
		"want": set(),
	},
	"a script of an owner that isn't known": {
		"job": running("unverified_scripts", "https://raw.githubusercontent.com/$GITHUB_REPOSITORY/main/i.sh"),
		"want": set(),
	},
	"a script of the owner's site": {"job": running("unverified_scripts", "https://me.github.io/i.sh"), "want": set()},
	"a script of the owner, through the API": {
		"job": running("unverified_scripts", "https://api.github.com/repos/me/x/contents/i.sh"),
		"want": set(),
	},
	"an action of the owner that downloads a third party's code": {
		"job": downloading("me/x@v1", ["https://get.example.com/i.sh"]),
		"want": {"C"},
	},
	"an action of the owner that downloads their own": {
		"job": downloading("me/x@v1", ["https://raw.githubusercontent.com/me/x/main/i.sh"]),
		"want": set(),
	},
	"an action of the owner that downloads something": {"job": downloading("me/x@v1", []), "want": set()},
	"a third party's action that downloads the owner's code": {
		"job": downloading("acme/x@v1", ["ghcr.io/me/x:1"]),
		"want": set(),
	},
	"a script that isn't known": {"job": {"check": "unverified_scripts", "link": {"refs": []}}, "want": set()},
	"what an action downloads": {"job": installing("", ["ubuntu-latest"]), "want": {"C"}},
	"a tool every runner has": {"job": installing("rustup", ["ubuntu-24.04", "macos-15-intel"]), "want": set()},
	"a small runner": {"job": installing("rustup", ["ubuntu-slim"]), "want": {"C"}},
	"another tool": {"job": installing("uv", ["ubuntu-latest"]), "want": {"C"}},
	"a runner of the owner": {"job": installing("rustup", ["self-hosted"]), "want": {"C"}},
	"a runner that isn't known": {"job": installing("rustup", []), "want": {"C"}},
	"a container": {
		"job": object.union(installing("rustup", ["ubuntu-latest"]), {"container": true}),
		"want": {"C"},
	},
	"a flaw": {"job": advised("acme/x@v1", ["GHSA-2"]), "want": {"D"}},
	"a flaw in an action of GitHub": {"job": advised("actions/cache@v1", ["GHSA-2"]), "want": {"D"}},
	"an advisory with no category": {"job": advised("acme/x@v1", ["GHSA-3"]), "want": {"D"}},
	"a malicious version": {"job": advised("acme/x@v1", ["GHSA-1", "GHSA-2"]), "want": {"E"}},
	"a commit of a malicious version": {"job": advised($"acme/x@{commit}", ["GHSA-1"]), "want": {"D"}},
}

test_grades[name] if {
	some name, tc in grades
	found := policy.paths with input as given([object.union(job, tc.job)])
	{path.grade | some path in found} == tc.want
}

test_the_job_that_reaches_the_most if {
	more := {"name": "release", "secrets": [token, object.union(token, {"name": "KEY"})]}
	found := policy.paths with input as given([job, object.union(job, more)])
	{path.title | some path in found} == {"If `acme/x@v1` is compromised, it can use KEY and TOKEN"}
}

test_every_secret_reaches_the_most if {
	named := {"name": "release", "secrets": [token, object.union(token, {"name": "KEY"})]}
	every_one := {"name": "call", "secrets": [object.union(token, {"name": "*"})]}
	found := policy.paths with input as given([object.union(job, named), object.union(job, every_one)])
	{path.title | some path in found} == {"If `acme/x@v1` is compromised, it can use every secret of the repository"}
}

test_two_scripts_on_a_line if {
	both := {"check": "unverified_scripts", "link": {"refs": ["https://a.example/i", "https://b.example/i"]}}
	found := policy.paths with input as given([object.union(job, both)])
	count(found) == 2
}

test_what_an_action_downloads if {
	found := policy.paths with input as given([object.union(job, installing("", ["ubuntu-latest"]))])
	{path.title | some path in found} == {"If what `acme/x@v1` downloads is compromised, it can use TOKEN"}
}

test_the_write_access if {
	write := {"scope": "contents", "level": "write", "file": "ci.yml", "line": 3}
	found := policy.paths with input as given([object.union(job, {"secrets": [], "permissions": [write]})])
	{path.title | some path in found} == {"If `acme/x@v1` is compromised, it can write to the repository"}
}

test_steps if {
	both := [
	object.union_n([job, running("forbidden_tags", "x:latest"), {"link": {"code": code}}]) |
		some code in ["GH-WORKFLOW-CONTAINER-1", "GH-WORKFLOW-CONTAINER-2"]
	]
	text := "the job `build` runs `x:latest`, which its owner can change"
	found := policy.paths with input as given(both)
	[path.steps | some path in found] == [[
		{
			"kind": "entry", "file": "ci.yml", "line": 8, "text": "someone takes over `x:latest`",
			"technique": "T1195.001",
		},
		{"kind": "link", "code": "GH-WORKFLOW-CONTAINER-1", "file": "ci.yml", "line": 8, "text": text},
		{"kind": "link", "code": "GH-WORKFLOW-CONTAINER-2", "file": "ci.yml", "line": 8, "text": text},
		{
			"kind": "goal", "file": "ci.yml", "line": 20, "text": "the job holds `TOKEN`",
			"technique": "T1552",
		},
	]]
}

rustup := "https://sh.rustup.rs"

changed := object.union(downloading("Acme/x/sub@v1", [rustup]), {"link": {"code": "GH-WORKFLOW-USES-8"}})

using := object.union(job, changed)

inside_the_action := object.union(job, {
	"check": "unverified_scripts",
	"link": {
		"code": "GH-WORKFLOW-RUN-3",
		"file": $"https://github.com/acme/x/blob/v1/action.yml",
		"line": 155,
		"refs": [rustup],
	},
})

both_uses := ["GH-WORKFLOW-USES-8", "GH-WORKFLOW-RUN-3"]

merged := {
	"the action and its download": {
		"jobs": [inside_the_action, using],
		"want": {{"title": $"If `{rustup}` is compromised, it can use TOKEN", "codes": both_uses}},
	},
	"the download of another action": {
		"jobs": [object.union(inside_the_action, {"link": {"file": "https://github.com/acme/y/blob/v1/action.yml"}}), using],
		"want": apart,
	},
	"the download of another job": {"jobs": [object.union(inside_the_action, {"name": "test"}), using], "want": apart},
	"a job of the same name that holds something else": {
		"jobs": [object.union(inside_the_action, {"secrets": [object.union(token, {"line": 40})]}), using],
		"want": apart,
	},
	"the source of another version": {
		"jobs": [object.union(inside_the_action, {"link": {"file": "https://github.com/acme/x/blob/v2/action.yml"}}), using],
		"want": apart,
	},
	"a second download that no finding names": {
		"jobs": [inside_the_action, object.union(using, {"link": {"refs": ["acme/x@v1", "https://b.example/i", rustup]}})],
		"want": {{"title": "If what `acme/x@v1` downloads is compromised, it can use TOKEN", "codes": both_uses}},
	},
	"a download that every runner has already": {
		"jobs": [
			object.union(inside_the_action, {"missing": "rustup"}),
			object.union(using, {"link": {"refs": ["acme/x@v1", "https://b.example/i", rustup]}}),
		],
		"want": {{
			"title": "If what `acme/x@v1` downloads is compromised, it can use TOKEN",
			"codes": ["GH-WORKFLOW-USES-8"],
		}},
	},
	"two downloads": {
		"jobs": [
			inside_the_action,
			object.union(inside_the_action, {"link": {"line": 160, "refs": ["https://b.example/i"]}}),
			object.union(using, {"link": {"refs": ["acme/x@v1", rustup, "https://b.example/i"]}}),
		],
		"want": {{
			"title": "If what `acme/x@v1` downloads is compromised, it can use TOKEN",
			"codes": ["GH-WORKFLOW-USES-8", "GH-WORKFLOW-RUN-3", "GH-WORKFLOW-RUN-3"],
		}},
	},
	"an action used on two lines": {
		"jobs": [inside_the_action, using, object.union(using, {"link": {"line": 12}})],
		"want": {{"title": $"If `{rustup}` is compromised, it can use TOKEN", "codes": both_uses}},
	},
}

apart := {
	{"title": "If what `Acme/x/sub@v1` downloads is compromised, it can use TOKEN", "codes": ["GH-WORKFLOW-USES-8"]},
	{"title": $"If `{rustup}` is compromised, it can use TOKEN", "codes": ["GH-WORKFLOW-RUN-3"]},
}

test_one_path_for_an_action_and_its_download[name] if {
	some name, tc in merged
	found := policy.paths with input as given(tc.jobs)
	{{"title": path.title, "codes": [step.code | some step in path.steps; step.code]} | some path in found} == tc.want
}

test_one_path_for_each_line_of_the_action if {
	found := policy.paths with input as given(merged["an action used on two lines"].jobs)
	count(found) == 2
}

test_the_download_of_a_job_that_the_path_does_not_show if {
	action := object.union(using, {"link": {"refs": ["acme/x@v1", "https://b.example/i", rustup]}})
	download := object.union(inside_the_action, {"missing": "rustup"})
	hosted := {"name": "hosted", "secrets": [token, object.union(token, {"name": "OTHER"})]}
	own := {"name": "own", "runners": ["self-hosted"]}
	jobs := [object.union(at, who) | some at in [action, download]; some who in [hosted, own]]
	found := policy.paths with input as given(jobs)
	{step.code | some path in found; some step in path.steps; step.code} == {"GH-WORKFLOW-USES-8", "GH-WORKFLOW-RUN-3"}
}
