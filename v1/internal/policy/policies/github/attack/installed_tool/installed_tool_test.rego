package github.attack.installed_tool_test

import data.github.attack.installed_tool as policy

step := {
	"uses": "", "inputs": {}, "folder": ".", "commands": [], "file": "ci.yml", "line": 5, "index": 5, "until": 5,
	"working_directory": ".", "locked": "",
}

changed(changes) := object.union(step, changes)

checkout := changed({"uses": "actions/checkout@v6"})

at(line, text, folder) := changed({
	"line": line, "index": line, "until": line,
	"commands": [{"text": text, "folder": folder}],
})

run := at(9, "mise run build", ".")

action(inputs) := changed({"uses": "jdx/mise-action@v4", "inputs": inputs, "line": 9, "index": 9, "until": 9})

job := {
	"name": "build", "state": "active", "runners": ["ubuntu-latest"], "container": false,
	"secrets": [{"name": "TOKEN", "file": "ci.yml", "line": 20}], "permissions": [], "steps": [checkout, run],
}

node := {"tool": "node", "source": "node", "project": "", "platforms": []}

found_at(line, installs) := {
	"link": {"code": "MISE-LOCKFILE-3", "file": "mise.toml", "line": line, "refs": []},
	"installs": installs,
}

given(changes, installs) := {
	"owner": "Me", "jobs": [object.union(job, changes)],
	"tools": [found_at(2, [object.union(node, changed) | some changed in installs])],
}

exposed := {"If `node` is compromised, it can use TOKEN"}

steps(list) := given({"steps": list}, [{}])

cases := {
	"a task": {"input": given({}, [{}]), "want": exposed},
	"no checkout": {"input": steps([run]), "want": set()},
	"a checkout of another repository": {
		"input": steps([changed({"uses": "actions/checkout@v6", "inputs": {"repository": "acme/x"}}), run]),
		"want": set(),
	},
	"a checkout in a folder": {
		"input": steps([changed({"uses": "actions/checkout@v6", "folder": "src"}), at(9, "mise install", "src")]),
		"want": exposed,
	},
	"a checkout of this repository by its name": {
		"input": steps([changed({"uses": "actions/checkout@v6", "inputs": {"repository": "${{github.repository}}"}}), run]),
		"want": exposed,
	},
	"a tool for each step": {
		"input": given(
			{"steps": [checkout, at(8, "mise install node", "."), at(9, "mise install jq", ".")]},
			[{}, {"tool": "jq"}],
		),
		"want": {"If one of the 2 mise tools of `mise.toml` is compromised, it can use TOKEN"},
	},
	"below a checkout in a folder": {
		"input": steps([changed({"uses": "actions/checkout@v6", "folder": "src"}), at(9, "mise install", "src/app")]),
		"want": exposed,
	},
	"outside of the checkout": {
		"input": steps([changed({"uses": "actions/checkout@v6", "folder": "src"}), run]),
		"want": set(),
	},
	"before the checkout": {"input": steps([at(3, "mise install", "."), checkout]), "want": set()},
	"beside the checkout": {
		"input": steps([
			object.union(at(3, "mise install", "."), {"until": 5}),
			checkout,
		]),
		"want": exposed,
	},
	"outside of the workspace": {"input": steps([checkout, at(9, "mise install", "$RUNNER_TEMP/x")]), "want": set()},
	"the action": {"input": steps([checkout, action({})]), "want": exposed},
	"the action that doesn't install": {"input": steps([checkout, action({"install": "false"})]), "want": set()},
	"the action with another config": {"input": steps([checkout, action({"mise_toml": "[tools]"})]), "want": set()},
	"the action for another tool": {"input": steps([checkout, action({"install_args": "jq"})]), "want": set()},
	"the locked mode": {"input": steps([checkout, object.union(run, {"locked": "1"})]), "want": set()},
	"a workflow turned off": {"input": given({"state": "disabled_manually"}, [{}]), "want": set()},
	"a job with nothing to reach": {"input": given({"secrets": []}, [{}]), "want": set()},
	"a tool of the same owner": {"input": given({}, [{"source": "github:me/x"}]), "want": set()},
	"a tool of another platform": {"input": given({}, [{"platforms": ["macos-arm64"]}]), "want": set()},
	"a tool of the runner's platform": {
		"input": given({"runners": ["macos-15"]}, [{"platforms": ["macos-arm64"]}]),
		"want": exposed,
	},
	"an arm runner": {
		"input": given({"runners": ["ubuntu-24.04-arm"]}, [{"platforms": ["linux-x64"]}]),
		"want": set(),
	},
	"a runner nobody knows": {"input": given({"runners": ["acme"]}, [{"platforms": ["linux-x64"]}]), "want": exposed},
	"a container": {
		"input": given({"runners": ["acme"], "container": true}, [{"platforms": ["linux-x64"]}]),
		"want": exposed,
	},
	"any tool, when the command names one": {
		"input": object.union(
			given({}, [{"tool": "*"}]),
			{"jobs": [object.union(job, {"steps": [checkout, at(9, "mise install jq", ".")]})]},
		),
		"want": {"If `*` is compromised, it can use TOKEN"},
	},
	"several tools": {
		"input": given({}, [{}, {"tool": "jq"}]),
		"want": {"If one of the 2 mise tools of `mise.toml` is compromised, it can use TOKEN"},
	},
}

test_paths[name] if {
	some name, tc in cases
	found := policy.paths with input as tc.input
	{path.title | some path in found} == tc.want
}

test_the_job_that_installs_the_most if {
	one := object.union(job, {"name": "one", "steps": [checkout, at(9, "mise install node", ".")]})
	found := policy.paths with input as object.union(given({}, [{}, {"tool": "jq"}]), {"jobs": [one, job]})
	{path.title | some path in found} == {"If one of the 2 mise tools of `mise.toml` is compromised, it can use TOKEN"}
}

test_the_job_that_reaches_the_most if {
	release := object.union(job, {"name": "release", "secrets": [{"name": "*", "file": "ci.yml", "line": 30}]})
	found := policy.paths with input as object.union(given({}, [{}]), {"jobs": [job, release]})
	{path.title | some path in found} == {"If `node` is compromised, it can use every secret of the repository"}
}

test_also_every_finding_about_the_tool if {
	tools := [found_at(7, [node]), found_at(4, [node])]
	found := policy.paths with input as object.union(given({}, [{}]), {"tools": tools})
	{link.line | some path in found; some link in path.also} == {4, 7}
}

test_one_path_for_a_tool_on_several_lines if {
	tools := [found_at(7, [node]), found_at(4, [node])]
	found := policy.paths with input as object.union(given({}, [{}]), {"tools": tools})
	[path.steps[0].line | some path in found] == [4]
}

test_steps if {
	found := policy.paths with input as given({}, [{}])
	text := "no lockfile entry says what to expect, so mise can't verify the download"
	[[path.grade, path.steps] | some path in found] == [["C", [
		{
			"kind": "entry", "file": "mise.toml", "line": 2, "text": "someone takes over `node`",
			"technique": "T1195.001",
		},
		{"kind": "link", "code": "MISE-LOCKFILE-3", "file": "mise.toml", "line": 2, "text": text},
		{"kind": "link", "file": "ci.yml", "line": 9, "text": "the job `build` installs it with mise"},
		{
			"kind": "goal", "file": "ci.yml", "line": 20, "text": "the job holds `TOKEN`",
			"technique": "T1552",
		},
	]]]
}
