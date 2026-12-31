package lib.github

# METADATA
# description: |
#   Where a step puts the files of the run that started this one, each place
#   with the steps that come after and still find the files there. A folder is
#   `.` for the root of the workspace. A step that keeps the archive closed, or
#   that reads the files of another run, puts none.
artifact_places(step, next) := found | unpacked if {
	found := {[place, _kept(from, later, place)] | some [place, from, later] in _downloaded(step, next)}
	unpacked := {[command.into, _kept(from, rest, command.into)] |
		some [place, later] in found
		some [command, from, rest] in _unpacks(later)
		not _inside(command.into, place)
		some path in command.paths
		_inside(path, place)
	}
}

_downloaded(step, next) := {[step.folder, step, next]} if {
	_downloads(step)
} else := {[command.into, from, rest] | some [command, from, rest] in _unpacks(next)} if {
	action(step.uses) == "actions/github-script"
	contains(step.inputs.script, "downloadArtifact")
	contains(step.inputs.script, "workflow_run")
} else := {[command.into, step, array.concat([_after(step, i)], next)] |
	some i, command in step.commands
	regex.match(`^gh run download(\s|$)`, command.text)
	_their_run_in(command.text, step.env)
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

_unpacks(steps) := {[command, step, rest] |
	early := [[k, s] | some k, s in steps; _may_outlast(k, s)]
	some i, step in steps
	some j, command in step.commands
	_extracts(command.text)
	beside := [s | some [k, s] in early; k < i; not _ended(s, step.index)]
	rest := array.flatten([beside, _after(step, j), array.slice(steps, i + 1, count(steps))])
}

_may_outlast(0, _)

_may_outlast(_, step) if step.until > step.index

_may_outlast(_, step) if step.later != []

_ended(step, index) if {
	step.until < index
	every range in step.later {
		not _within(index, range)
	}
}

_within(index, range) if {
	range.from <= index
	index <= range.to
}

_after(step, i) := object.union(step, {"commands": array.slice(step.commands, i + 1, count(step.commands))})

_extracts(text) if {
	regex.match(`^(sudo\s+)?unzip\s`, text)
	not regex.match(`\s-\w*[pltZ]`, text)
}

_extracts(text) if regex.match(`^(sudo\s+)?tar\s+((-\S+\s+)*-\w*x|\w*x|(-\S+\s+)*--extract)`, text)

_kept(from, steps, place) := _before_any(_removals(from, steps, place), steps)

# METADATA
# description: |
#   Where a checkout puts a stranger's code, with the steps that can still find
#   it there. A later checkout of what may be their code again doesn't count.
checkout_place(step, next) := [step.folder, _before_any(replaced, next)] if {
	replaced := {checkout |
		some checkout in _removals(step, next, step.folder)
		source := [object.get(checkout.inputs, name, "") | some name in ["ref", "repository"]]
		not contains(concat(" ", source), "${{")
	}
}

_before_any(removals, steps) := [step |
	some step in steps
	step.index <= end
	not step.index in places
	not _after_one(spread, step.index)
] if {
	places := {removal.index | some removal in removals}
	spread := {removal | some removal in removals; removal.later != []}
	end := min({removal.until | some removal in (removals - spread)} | {max({0} | {step.index | some step in steps})})
}

_after_one(removals, index) if {
	some removal in removals
	_ended(removal, index)
}

_removals(from, steps, place) := {step |
	some step in steps
	action(step.uses) == "actions/checkout"
	step.conditions == []
	not step.canceled
	_ended(from, step.index)
	lower(object.get(step.inputs, "clean", "true")) == "true"
	_inside(place, step.folder)
}

_inside(path, folder) if path == folder

_inside(path, folder) if startswith(path, $"{folder}/")

_inside(path, ".") if not regex.match(`^([/$~]|\.\.(/|$))`, path)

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
	not data.lib.commands.only_looks_like_running(command.text)
	_runs(command, place)
}

_runs(command, place) if {
	command.script != ""
	_inside(command.script, place)
}

_runs(command, place) if {
	command.script == ""
	_inside(command.folder, place)
	data.lib.commands.runs_code([command.text])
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
