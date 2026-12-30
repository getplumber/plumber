package gitlab.attack.installed_tool_test

import data.gitlab.attack.installed_tool as policy

job := {
	"name": "build", "file": ".gitlab-ci.yml", "line": 2,
	"rules": [], "only": [], "except": [], "environment": "", "tags": [], "locked": "",
	"commands": [{"text": "mise run build", "folder": ".", "file": ".gitlab-ci.yml", "line": 4}],
}

node := {"tool": "node", "source": "node", "project": "", "platforms": ["linux-x64"]}

token := {"name": "TOKEN", "type": "env_var", "environment": "*", "protected": true, "masked": true}

settings := {
	"host": "gitlab.com", "group": "me", "workflow": [], "variables": [token], "jobs": [job],
	"tools": [{"link": {"code": "MISE-LOCKFILE-5", "file": "mise.lock", "line": 8, "refs": []}, "installs": [node]}],
}

given(changes, tool) := json.patch(settings, array.concat(
	[{"op": "add", "path": $"jobs/0/{name}", "value": value} | some name, value in changes],
	[{"op": "add", "path": $"tools/0/installs/0/{name}", "value": value} | some name, value in tool],
))

cases := {
	"a task": {"input": given({}, {}), "want": true},
	"the locked mode": {"input": given({"locked": "1"}, {}), "want": false},
	"a runner of another system": {"input": given({"tags": ["saas-macos-medium-m1"]}, {}), "want": false},
	"a tool of the same group": {"input": given({}, {"source": "gitlab:Me/x"}), "want": false},
	"a tool of another group": {"input": given({}, {"source": "gitlab:acme/x"}), "want": true},
	"a tool, without the project": {
		"input": object.union(given({}, {"source": "gitlab:me/x"}), {"host": "", "group": ""}),
		"want": true,
	},
	"a job in another environment": {
		"input": object.union(given({}, {}), {"variables": [object.union(token, {"environment": "production"})]}),
		"want": false,
	},
}

test_paths[name] if {
	some name, tc in cases
	found := policy.paths with input as tc.input
	{true | count(found) == 1} == {true | tc.want}
}

test_the_path if {
	found := policy.paths with input as given({}, {})
	text := "the lockfile has no checksum for it, so mise can't verify the download"
	found == {{
		"grade": "C",
		"title": "If `node` is compromised, it can use TOKEN",
		"also": {{"code": "MISE-LOCKFILE-5", "file": "mise.lock", "line": 8, "refs": []}},
		"steps": [
			{
				"kind": "entry", "file": "mise.lock", "line": 8, "text": "someone takes over `node`",
				"technique": "T1195.001",
			},
			{"kind": "link", "code": "MISE-LOCKFILE-5", "file": "mise.lock", "line": 8, "text": text},
			{"kind": "link", "file": ".gitlab-ci.yml", "line": 4, "text": "the job `build` installs it with mise"},
			{
				"kind": "goal", "text": "the job holds `TOKEN`, set in the CI/CD settings",
				"technique": "T1552",
			},
		],
	}}
}
