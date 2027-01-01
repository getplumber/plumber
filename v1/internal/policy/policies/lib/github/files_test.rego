package lib.github_test

import data.lib.github

placed(i, step) := object.union({"index": i, "until": i, "later": [], "canceled": false}, step)

in_order(steps) := [placed(i + 1, step) | some i, step in steps]

files_step(facts) := object.union(
	{
		"uses": "", "inputs": {}, "env": {}, "folder": ".", "commands": [], "parsed": true,
		"file": "ci.yml", "line": 12, "conditions": [],
	},
	facts,
)

run(facts) := object.union({"text": "", "folder": ".", "script": "", "into": ".", "paths": []}, facts)

running(facts) := files_step({"commands": [run(facts)]})

theirs := "${{ github.event.workflow_run.id }}"

official(inputs) := {
	"uses": "actions/download-artifact@v8",
	"folder": "dist",
	"inputs": object.union({"run-id": theirs, "github-token": "x"}, inputs),
}

community(inputs) := {"uses": "dawidd6/action-download-artifact@v11", "inputs": inputs}

script := {
	"uses": "actions/github-script@v8",
	"inputs": {"script": "github.rest.actions.downloadArtifact({run_id: context.payload.workflow_run.id})"},
}

checkout(facts) := files_step(object.union({"uses": "actions/checkout@v6"}, facts))

after := running({"text": "ls"})

untar := running({"text": "tar -xf dist/b.tar -C out", "into": "out", "paths": ["dist/b.tar"]})

places_cases := {
	"an official download": {"step": official({}), "want": {["dist", 1]}},
	"without a token": {"step": official({"github-token": ""}), "want": set()},
	"its own run": {"step": official({"run-id": "${{ github.run_id }}"}), "want": set()},
	"a run that something else gives": {"step": official({"run-id": "${{ steps.a.outputs.id }}"}), "want": set()},
	"another repository": {"step": official({"repository": "acme/tools"}), "want": set()},
	"this repository": {"step": official({"repository": "${{ github.repository }}"}), "want": {["dist", 1]}},
	"an archive that stays closed": {"step": official({"skip-decompress": "TRUE"}), "want": set()},
	"dawidd6, by run": {"step": community({"run_id": theirs}), "want": {[".", 1]}},
	"dawidd6, with the forks": {"step": community({"allow_forks": "True"}), "want": {[".", 1]}},
	"dawidd6, without the forks": {"step": community({"workflow": "ci.yml"}), "want": set()},
	"dawidd6, closed": {"step": community({"run_id": theirs, "skip_unpack": "true"}), "want": set()},
	"a script, then each unzip": {
		"step": script,
		"next": [
			files_step({"commands": [
				run({"text": "unzip a.zip", "into": "a"}),
				run({"text": "unzip b.zip", "into": "b"}),
			]}),
			after,
		],
		"want": {["a", 2], ["b", 2]},
	},
	"a script that opens nothing": {"step": script, "want": set()},
	"another script": {
		"step": {"uses": "actions/github-script@v8", "inputs": {"script": "x"}},
		"next": [running({"text": "unzip a.zip"})],
		"want": set(),
	},
	"gh, twice": {
		"step": {"commands": [
			run({"text": "gh run download -n a ${E_github_event_workflow_run_id}", "into": "a"}),
			run({"text": "gh run download ${E_github_event_workflow_run_id}", "into": "b"}),
		]},
		"want": {["a", 2], ["b", 2]},
	},
	"gh, by a variable": {
		"step": {"env": {"ID": theirs}, "commands": [run({"text": `gh run download "$ID"`})]},
		"want": {[".", 2]},
	},
	"gh, for its own run": {"step": {"commands": [run({"text": "gh run download $GITHUB_RUN_ID"})]}, "want": set()},
	"another action": {"step": {"uses": "acme/x@v1"}, "want": set()},
	"an archive opened elsewhere": {"step": official({}), "next": [untar, after], "want": {["dist", 2], ["out", 2]}},
	"an archive that is only printed": {
		"step": script,
		"next": [running({"text": "unzip -p pr.zip NR"})],
		"want": set(),
	},
	"an archive that is created": {
		"step": official({}),
		"next": [running({"text": "tar -czf linux-x64.tar.gz dist/", "paths": ["dist"]})],
		"want": {["dist", 1]},
	},
	"an archive of the repository": {
		"step": official({}),
		"next": [running({"text": "unzip x.zip", "into": "out", "paths": ["x.zip"]})],
		"want": {["dist", 1]},
	},
	"a checkout at the root": {"step": official({}), "next": [after, checkout({}), after], "want": {["dist", 1]}},
	"a checkout that something runs beside": {
		"step": official({}),
		"next": [checkout({"until": 2}), after, after],
		"want": {["dist", 1]},
	},
	"a checkout that starts before the download ends": {
		"step": object.union(official({}), {"until": 1}),
		"next": [checkout({}), after],
		"want": {["dist", 2]},
	},
	"an archive opened beside what comes before": {
		"step": official({}),
		"next": [object.union(after, {"until": 2}), untar, after],
		"want": {["dist", 3], ["out", 3]},
	},
	"an archive opened beside the rest of the download": {
		"step": {"index": 1, "until": 3, "commands": [
			run({"text": "gh run download ${E_github_event_workflow_run_id}", "into": "dist"}),
			run({"text": "out/run.sh"}),
		]},
		"next": [object.union(untar, {"index": 0, "until": 1})],
		"want": {["dist", 2], ["out", 2]},
	},
	"an archive opened beside an action that comes before": {
		"step": official({}),
		"next": [after, object.union(after, {"later": [{"from": 3, "to": 3}]}), untar],
		"want": {["dist", 3], ["out", 2]},
	},
	"a checkout that is canceled": {
		"step": official({}),
		"next": [checkout({"canceled": true}), after],
		"want": {["dist", 2]},
	},
	"a checkout in an action that another step runs beside": {
		"step": official({}),
		"next": [checkout({"later": [{"from": 3, "to": 3}]}), after, after, after],
		"want": {["dist", 1]},
	},
	"an archive opened after what comes before": {
		"step": official({}),
		"next": [object.union(after, {"until": 1}), after, untar],
		"want": {["dist", 3], ["out", 1]},
	},
	"a checkout of a parent": {
		"step": object.union(official({}), {"folder": "app/dist"}),
		"next": [checkout({"folder": "app"}), after],
		"want": {["app/dist", 0]},
	},
	"a checkout beside it": {"step": official({}), "next": [checkout({"folder": "app"})], "want": {["dist", 1]}},
	"a checkout that keeps the files": {
		"step": official({}),
		"next": [checkout({"inputs": {"clean": "false"}}), after],
		"want": {["dist", 2]},
	},
	"a checkout and a temporary folder": {
		"step": object.union(official({}), {"folder": "$RUNNER_TEMP/x"}),
		"next": [checkout({}), after],
		"want": {["$RUNNER_TEMP/x", 2]},
	},
}

test_artifact_places[name] if {
	some name, tc in places_cases
	found := github.artifact_places(placed(0, files_step(tc.step)), in_order(object.get(tc, "next", [after])))
	{[place, count(steps)] | some [place, steps] in found} == tc.want
}

test_checkout_place[name] if {
	some name, tc in {
		"their code stays": {"next": [after], "want": 1},
		"the repository's code replaces it": {"next": [checkout({}), after], "want": 0},
		"the repository's code, beside another step": {"next": [checkout({"until": 2}), after, after], "want": 1},
		"their code again": {"next": [checkout({"inputs": {"ref": "${{ github.head_ref }}"}}), after], "want": 2},
	}
	[place, steps] := github.checkout_place(placed(0, checkout({})), in_order(tc.next))
	[place, count(steps)] == [".", tc.want]
}

runs_cases := {
	"a build at the root": {"step": running({"text": "npm ci"}), "place": ".", "want": true},
	"a build beside the folder": {"step": running({"text": "npm ci"}), "place": "dist", "want": false},
	"a build in the folder": {
		"step": running({"text": "npm ci", "folder": "dist/app"}),
		"place": "dist",
		"want": true,
	},
	"a build out of the workspace": {
		"step": running({"text": "npm ci", "folder": "/tmp/x"}),
		"place": ".",
		"want": false,
	},
	"their script": {
		"step": running({"text": "bash dist/x.sh", "script": "dist/x.sh"}),
		"place": "dist",
		"want": true,
	},
	"the repository's script, from their folder": {
		"step": running({"text": "../x.sh", "script": "x.sh", "folder": "dist"}),
		"place": "dist",
		"want": false,
	},
	"a script beside the workspace": {
		"step": running({"text": "../x.sh", "script": "../x.sh"}),
		"place": ".",
		"want": false,
	},
	"their package": {
		"step": running({"text": "pip install dist/x.whl", "paths": ["dist/x.whl"]}),
		"place": "dist",
		"want": true,
	},
	"their package, without its scripts": {
		"step": running({"text": "npm install --ignore-scripts dist/x.tgz", "paths": ["dist/x.tgz"]}),
		"place": "dist",
		"want": false,
	},
	"their action": {"step": files_step({"uses": "./dist/action"}), "place": "dist", "want": true},
	"the repository's action": {"step": files_step({"uses": "./action"}), "place": "dist", "want": false},
}

test_runs_from[name] if {
	some name, tc in runs_cases
	{true | github.runs_from(tc.step, tc.place)} == {true | tc.want}
}

step := {"file": "ci.yml", "line": 7}

test_text if {
	github.text({"ref": "a"}) == {"ref": "a", "via": [], "conditions": []}
	github.text({"ref": "a", "via": [step], "conditions": ["c"]}) == {"ref": "a", "via": [step], "conditions": ["c"]}
}

test_sent_from if {
	github.sent_from([]) == ""
	github.sent_from([step, {"file": "a.yml", "line": 1}]) == " sent from ci.yml:7"
}
