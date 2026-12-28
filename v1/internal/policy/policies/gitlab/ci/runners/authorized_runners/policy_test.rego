package gitlab.ci.runners.authorized_runners_test

import data.gitlab.ci.runners.authorized_runners as policy

variable := `\$\{\w+\}|\$\w+|%\w+%`

regex_of(source) := concat("", [
	"(?s)^",
	replace(regex.replace(source, `[.$(){}|+^]`, `\$0`), "*", ".*"),
	"$",
])

glob_of(source) := {"source": source, "regex": regex_of(source)}

pattern(source) := {
	"regex": regex_of(source),
	"prefix": parts[0],
	"suffix": parts[count(parts) - 1],
	"literal": count(parts) == 1,
	"variable": regex.match(variable, source),
	"github_expression": contains(source, "${{"),
} if {
	parts := split(source, "*")
}

tag(text) := {"text": text, "match": text, "variable": false, "prefix": text, "suffix": text} if {
	not regex.match(variable, text)
} else := {
	"text": text,
	"match": text,
	"variable": true,
	"values": [concat("", parts), concat("\u0000\u0000", parts)],
	"prefix": parts[0],
	"suffix": parts[count(parts) - 1],
} if {
	parts := regex.split(variable, text)
}

request(texts, matrix) := {"labels": [tag(text) | some text in texts], "written": [], "matrix": matrix}

job(name, requests, fields) := object.union(
	{
		"name": name, "file": ".gitlab-ci.yml", "line": 4, "trigger": false, "tags_resolved": true, "requests": requests,
		"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
		"gitlab_report_types": [], "gitlab_keywords": [], "commands": [], "scripts": [],
	},
	fields,
)

settings(authorized, forbidden, hosted) := {
	"applies_to": {"capabilities": [], "all_jobs": true},
	"authorized_runners": [{"labels": [pattern(label) | some label in labels]} | some labels in authorized],
	"forbidden_labels": [pattern(label) | some label in forbidden],
	"forbid_github_or_gitlab_hosted_runners": hosted,
	"capabilities": [],
}

secrets := {"applies_to": {"capabilities": ["secrets_access"], "all_jobs": false}, "capabilities": [
	{"name": "other", "recognizers": [{"tool": "make", "commands": [glob_of("make *")]}]},
	{"name": "secrets_access", "recognizers": [{"tool": "vault", "commands": [glob_of("vault *")]}]},
]}

corp_secrets := object.union(settings([["corp"]], [], false), secrets)

reads_secrets := {"commands": ["make all", "vault kv get x"]}

messages := {
	"no job": {"jobs": [], "config": corp_secrets, "want": set()},
	"out of scope": {
		"jobs": [job("build", [request([], {})], {"commands": ["make all"]})], "config": corp_secrets, "want": set(),
	},
	"no runner tag": {
		"jobs": [job("a", [request([], {})], reads_secrets)],
		"config": corp_secrets,
		"want": {concat("", [
			"Job `a` has the capability `secrets_access` (`vault`) and ",
			"asks for no runner tag, which satisfies no authorized runner.",
		])},
	},
	"each request on its own, one authorized": {
		"jobs": [job(
			"deploy",
			[request(["shared", "x"], {}), request(["amd"], {"OS": "amd", "A": "1"}), request(["corp"], {"OS": "corp"})],
			reads_secrets,
		)],
		"config": corp_secrets,
		"want": {
			concat("", [
				"Job `deploy` has the capability `secrets_access` (`vault`) and ",
				"asks for the runner labels `shared`, `x`, which satisfies no authorized runner.",
			]),
			concat("", [
				"Job `deploy` has the capability `secrets_access` (`vault`) and ",
				"in the matrix combination `A=1`, `OS=amd` ",
				"asks for the runner label `amd`, which satisfies no authorized runner.",
			]),
		},
	},
	"every job": {
		"jobs": [job("build", [request(["$POOL"], {})], {})],
		"config": settings([["corp"]], [], false),
		"want": {concat("", [
			"Job `build` asks for the runner label `$POOL`, ",
			"whose expressions decide whether it is an authorized runner.",
		])},
	},
	"a matrix that leaves a variable": {
		"jobs": [job("build", [request(["a-$ZONE"], {"POOL": "a"})], {})],
		"config": settings([["a-*-prod"]], [], false),
		"want": {concat("", [
			"Job `build` in the matrix combination `POOL=a` asks for the runner label `a-$ZONE`, ",
			"whose expressions decide whether it is an authorized runner.",
		])},
	},
	"a trigger job, every job in scope": {
		"jobs": [job("bridge", [request([], {})], {"trigger": true})],
		"config": settings([["corp"]], [], false),
		"want": set(),
	},
	"tags that can't be read, every job in scope": {
		"jobs": [job("build", [request([], {})], {"tags_resolved": false})],
		"config": settings([["corp"]], [], false),
		"want": set(),
	},
	"tags that can't be read, in a job that has the capability": {
		"jobs": [job("build", [request(["$X"], {})], object.union(reads_secrets, {"tags_resolved": false}))],
		"config": corp_secrets,
		"want": set(),
	},
	"a trigger job that has the capability": {
		"jobs": [job("bridge", [request([], {})], object.union(reads_secrets, {"trigger": true}))],
		"config": corp_secrets,
		"want": set(),
	},
}

test_message[name] if {
	some name, tc in messages
	found := policy.deny with input as {"host": "", "jobs": tc.jobs, "scripts": {}, "config": tc.config}
	{f.message | some f in found} == tc.want
}

test_finding_fields if {
	found := policy.deny with input as {
		"host": "",
		"jobs": [job("a", [request(["shared"], {}), request(["$X"], {})], {})],
		"scripts": {},
		"config": settings([["corp"]], [], false),
	}
	{object.remove(f, ["message"]) | some f in found} == {
		{"code": "GL-CI-RUNNERS-1", "file": ".gitlab-ci.yml", "line": 4, "job": "a"},
		{"code": "GL-CI-RUNNERS-2", "file": ".gitlab-ci.yml", "line": 4, "job": "a"},
	}
}
