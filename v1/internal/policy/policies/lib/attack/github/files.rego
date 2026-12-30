package lib.attack.github

# METADATA
# description: |
#   Where a step puts the files of the run that started this one, each place
#   with the steps that come after and still find the files there. A folder is
#   `.` for the root of the workspace. A step that keeps the archive closed, or
#   that reads the files of another run, puts none.
artifact_places(step, next) := found | unpacked if {
	found := {[place, _kept(later, place)] | some [place, later] in _downloaded(step, next)}
	unpacked := {[command.into, _kept(rest, command.into)] |
		some [place, later] in found
		some [command, rest] in _unpacks(later)
		not _inside(command.into, place)
		some path in command.paths
		_inside(path, place)
	}
}

_downloaded(step, next) := {[step.folder, next]} if {
	_downloads(step)
} else := {[command.into, rest] | some [command, rest] in _unpacks(next)} if {
	action(step.uses) == "actions/github-script"
	contains(step.inputs.script, "downloadArtifact")
	contains(step.inputs.script, "workflow_run")
} else := {[command.into, _rest(steps, 0, i)] |
	some i, command in step.commands
	regex.match(`^gh run download(\s|$)`, command.text)
	_their_run_in(command.text, step.env)
} if {
	steps := array.concat([step], next)
}

_downloads(step) if {
	action(step.uses) == "actions/download-artifact"
	_their_run(step.inputs["run-id"])
	object.get(step.inputs, "github-token", "") != ""
	_this_repository(object.get(step.inputs, "repository", ""))
	not _true(step.inputs, "skip-decompress")
}

_downloads(step) if {
	action(step.uses) == "dawidd6/action-download-artifact"
	_searched(step.inputs)
	_this_repository(object.get(step.inputs, "repo", ""))
	not _true(step.inputs, "skip_unpack")
}

_their_run(id) if contains(id, "github.event.workflow_run.id")

_their_run_in(text, _) if contains(text, "E_github_event_workflow_run_id")

_their_run_in(text, env) if {
	some name, value in env
	_their_run(value)
	some written in [$"$\{{name}}", $"${name}"]
	contains(text, written)
}

_searched(inputs) if _their_run(inputs.run_id)

_searched(inputs) if _true(inputs, "allow_forks")

_this_repository("")

_this_repository(name) if contains(name, "${{")

_true(inputs, name) if lower(object.get(inputs, name, "")) == "true"

_unpacks(steps) := {[command, _rest(steps, i, j)] |
	some i, step in steps
	some j, command in step.commands
	_extracts(command.text)
}

_extracts(text) if {
	regex.match(`^(sudo\s+)?unzip\s`, text)
	not regex.match(`\s-\w*[pltZ]`, text)
}

_extracts(text) if regex.match(`^(sudo\s+)?tar\s+((-\S+\s+)*-\w*x|\w*x|(-\S+\s+)*--extract)`, text)

_rest(steps, i, j) := array.concat([object.union(step, {"commands": commands})], after) if {
	step := steps[i]
	commands := array.slice(step.commands, j + 1, count(step.commands))
	after := array.slice(steps, i + 1, count(steps))
}

_kept(steps, place) := array.slice(steps, 0, min({count(steps)} | _removals(steps, place)))

# METADATA
# description: |
#   Where a checkout puts a stranger's code, with the steps that still find it
#   there. A later checkout of what may be their code again doesn't count.
checkout_place(folder, next) := [folder, array.slice(next, 0, min({count(next)} | replaced))] if {
	replaced := {i |
		some i in _removals(next, folder)
		source := [object.get(next[i].inputs, name, "") | some name in ["ref", "repository"]]
		not contains(concat(" ", source), "${{")
	}
}

_removals(steps, place) := {i |
	some i, step in steps
	action(step.uses) == "actions/checkout"
	step.conditions == []
	lower(object.get(step.inputs, "clean", "true")) == "true"
	_inside(place, step.folder)
}

_inside(path, folder) if path == folder

_inside(path, folder) if startswith(path, $"{folder}/")

_inside(path, ".") if not regex.match(`^([/$~]|\.\.(/|$))`, path)

# METADATA
# description: |
#   The first step that runs what is in the folder, with what may stop it. A
#   step that surely runs it comes first.
running_step(steps, place, key) := [doubts, at] if {
	[_, _, doubts, at] := min({[count(stops), i, stops, {"file": step.file, "line": step.line}] |
		some i, step in steps
		passes(key, step.conditions)
		stops := array.concat(guards(step, step.conditions, key), _doubts(step, place))
	})
}

_doubts(step, place) := [] if {
	runs_from(step, place)
} else := [barrier(step.file, step.line, "nothing proves that this step runs their code")] if {
	not _harmless(step)
}

# METADATA
# scope: document
# description: The step surely runs what is in the folder.
runs_from(step, ".") if _certain(step)

runs_from(step, place) if {
	startswith(step.uses, "./")
	_inside(trim_prefix(step.uses, "./"), place)
}

runs_from(step, place) if {
	some command in step.commands
	not data.lib.attack.safe(command.text)
	_runs(command, place)
}

_runs(command, place) if {
	command.script != ""
	_inside(command.script, place)
}

_runs(command, place) if {
	command.script == ""
	_inside(command.folder, place)
	data.lib.attack.runs_code([command.text])
}

_runs(command, place) if {
	regex.match(`^(sudo\s+)?(npm|pnpm|yarn|pip3?|python3?\s+-m\s+pip)\s+(add|i|install)\s`, command.text)
	some path in command.paths
	_inside(path, place)
}

_certain(step) if startswith(step.uses, "./")

_certain(step) if action(step.uses) in _runners

_certain(step) if {
	action(step.uses) == "docker/build-push-action"
	regex.match(`^(\.|[\w-]+(/|$))`, object.get(step.inputs, "context", ""))
}

_certain(step) if {
	action(step.uses) == "actions/github-script"
	regex.match(_loads_their_file, object.get(step.inputs, "script", ""))
}

_loads_their_file := concat("", [
	`\b(require|import)\s*\(\s*["'`, "`", `](\.{1,2}/|\$\{\{?\s*(github\.workspace|process\.env\.GITHUB_WORKSPACE))`,
])

_runners := {
	"bahmutov/npm-install",
	"borales/actions-yarn",
	"cypress-io/github-action",
	"goreleaser/goreleaser-action",
	"gradle/gradle-build-action",
	"jdx/mise-action",
	"jfrog/frogbot",
	"pre-commit/action",
	"pypa/cibuildwheel",
}

_harmless(step) if {
	step.uses == ""
	step.parsed
	data.lib.attack.harmless([command.text | some command in step.commands])
}

_harmless(step) if regex.match(_quiet_actions, action(step.uses))

_harmless(step) if {
	action(step.uses) == "actions/github-script"
	script := regex.replace(object.get(step.inputs, "script", ""), _own_modules, "")
	not regex.match(`\b(require|import|exec|execSync|spawn|spawnSync|eval)\b`, script)
}

_own_modules := `require\(["'](node:)?(fs|path|os|util|url|crypto)(/promises)?["']\)`

_quiet_actions := concat("", [
	`^(actions/(checkout|cache|setup-[\w-]+|upload-artifact|download-artifact|labeler`,
	`|create-github-app-token)(/.*)?|dependabot/fetch-metadata)$`,
])
