package gitlab.attack.dependency_test

import data.gitlab.attack.dependency as policy

rule(starts, outside) := {
	"if": "$X", "when": "", "starts": starts, "outside": outside, "partial": false,
	"file": ".gitlab-ci.yml", "line": 5,
}

at(refs) := {"code": "GL-CI-IMAGE-3", "file": ".gitlab-ci.yml", "line": 3, "refs": refs}

job := {
	"name": "build", "file": ".gitlab-ci.yml", "line": 2,
	"rules": [], "only": [], "except": [], "environment": "",
	"link": at(["node:22"]), "check": "forbidden_tags",
}

variable := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": true, "masked": true}

settings := {
	"host": "gitlab.com", "registry": "registry.gitlab.com", "group": "me",
	"jobs": [], "includes": [], "workflow": [], "variables": [variable],
}

running(refs, changes) := {"jobs": [object.union_n([job, {"link": at(refs)}, changes])]}

merge_requests := {"rules": [rule("yes", "no")]}

open := {"variables": [object.union(variable, {"protected": false})]}

production := {"variables": [object.union(variable, {"environment": "production"})]}

commit := "0123456789012345678901234567890123456789"

cases := {
	"an image": {"input": running(["node:22"], {}), "want": {"C"}},
	"an image of the same group": {"input": running(["registry.gitlab.com/Me/x:1"], {}), "want": set()},
	"an image of GitLab": {"input": running(["registry.gitlab.com/gitlab-org/cli:latest"], {}), "want": set()},
	"an image, without the project": {
		"input": object.union(running(["registry.gitlab.com/me/x:1"], {}), {"host": "", "registry": "", "group": ""}),
		"want": {"C"},
	},
	"a script": {"input": running(["https://get.example.com/i.sh"], {"check": "unverified_scripts"}), "want": {"C"}},
	"a script of the same group": {
		"input": running(["https://gitlab.com/me/x/-/raw/main/i.sh"], {"check": "unverified_scripts"}),
		"want": set(),
	},
	"a script of a commit": {
		"input": running([$"https://gitlab.com/acme/x/-/raw/{commit}/i.sh"], {"check": "unverified_scripts"}),
		"want": set(),
	},
	"a script of the same group, through the API": {
		"input": running(
			["https://gitlab.com/api/v4/projects/me%2Fx/repository/files/i.sh/raw"],
			{"check": "unverified_scripts"},
		),
		"want": set(),
	},
	"a script of a project number": {
		"input": running(["https://gitlab.com/api/v4/projects/12/packages/i.sh"], {"check": "unverified_scripts"}),
		"want": set(),
	},
	"a script of a group that isn't known": {
		"input": running(["https://gitlab.com/$CI_PROJECT_PATH/-/raw/main/i.sh"], {"check": "unverified_scripts"}),
		"want": set(),
	},
	"a script that leaves the group": {
		"input": running(["https://gitlab.com/me/../evil/x/-/raw/main/i.sh"], {"check": "unverified_scripts"}),
		"want": {"C"},
	},
	"an image of the same group, with the port": {
		"input": running(["registry.gitlab.com:443/me/x:1"], {}),
		"want": set(),
	},
	"an image of GitLab's scanners": {
		"input": running(["registry.gitlab.com/security-products/semgrep:6"], {}),
		"want": set(),
	},
	"an image of Docker Hub through the group": {
		"input": running(["gitlab.com/me/dependency_proxy/containers/node:22"], {}),
		"want": {"C"},
	},
	"feature branches, with a protected variable": {
		"input": running(["node:22"], {"except": ["tags", "main"]}),
		"want": set(),
	},
	"feature branches, with an open variable": {
		"input": object.union(running(["node:22"], {"except": ["tags", "main"]}), open),
		"want": {"C"},
	},
	"branches except main, with an open variable": {
		"input": object.union(running(["node:22"], {"only": ["branches"], "except": ["main", "tags"]}), open),
		"want": {"C"},
	},
	"a job with rules, with an open variable": {
		"input": object.union(running(["node:22"], {"rules": [rule("no", "yes")]}), open),
		"want": {"C"},
	},
	"no branch and no tag": {
		"input": object.union(running(["node:22"], {"except": ["tags", "branches"]}), open),
		"want": set(),
	},
	"a pipeline that never starts": {
		"input": object.union(
			{"includes": [at(["gitlab.com/acme/ci"])], "workflow": [object.union(rule("yes", "yes"), {"when": "never"})]},
			open,
		),
		"want": set(),
	},
	"a protected variable in merge requests": {"input": running(["node:22"], merge_requests), "want": set()},
	"an open variable in merge requests": {
		"input": object.union(running(["node:22"], merge_requests), open),
		"want": {"C"},
	},
	"a variable of another environment": {
		"input": object.union(running(["node:22"], {}), production),
		"want": set(),
	},
	"an include": {"input": {"includes": [at(["gitlab.com/acme/ci"])]}, "want": {"C"}},
	"an include that can name any environment": {
		"input": object.union({"includes": [at(["gitlab.com/acme/ci"])]}, production),
		"want": {"C"},
	},
	"an include of GitLab": {"input": {"includes": [at(["gitlab.com/components/sast"])]}, "want": set()},
	"an include in merge requests only": {
		"input": {"includes": [at(["gitlab.com/acme/ci"])], "workflow": [rule("yes", "no")]},
		"want": set(),
	},
	"an include with an open variable": {
		"input": object.union({"includes": [at(["gitlab.com/acme/ci"])], "workflow": [rule("yes", "no")]}, open),
		"want": {"C"},
	},
}

test_grades[name] if {
	some name, tc in cases
	found := policy.paths with input as object.union(settings, tc.input)
	{path.grade | some path in found} == tc.want
}

test_steps if {
	given := object.union(settings, running(["https://get.example.com/i.sh"], {"check": "unverified_scripts"}))
	found := policy.paths with input as given
	found == {{
		"grade": "C",
		"title": "If `https://get.example.com/i.sh` is compromised, it can use TOKEN",
		"steps": [
			{
				"kind": "entry", "file": ".gitlab-ci.yml", "line": 3,
				"text": "someone takes over `https://get.example.com/i.sh`",
				"technique": "T1195.001",
			},
			{
				"kind": "link", "code": "GL-CI-IMAGE-3", "file": ".gitlab-ci.yml", "line": 3,
				"text": "the job `build` runs what it downloads, without checking it",
			},
			{
				"kind": "goal", "text": "the job holds `TOKEN`, set in the CI/CD settings",
				"technique": "T1552",
			},
		],
	}}
}
