# METADATA
# title: A tool that mise installs runs in a job
# description: |
#   mise installs the tools of the repository's config in the job, and the job
#   gives them everything it holds. The input gives the tools that a finding
#   says mise can't verify, and the steps of each job that may install them. A
#   path needs a checkout of this repository, a step that installs the tool,
#   and something worth reaching. A tool of the repository's own organization
#   isn't a third party.
package github.attack.installed_tool

import data.lib.attack
import data.lib.attack.github
import data.lib.attack.mise

# METADATA
# title: Paths of an installed tool
# entrypoint: true
# description: For each file and the tools a finding names, the job where they reach the most.
paths contains {
	"grade": attack.exposure,
	"title": $"If {tools} is compromised, it can {github.reach(found.goals)}",
	"also": {other.link | some [_, other] in ranked},
	"whole": github.whole(found.goals),
	"steps": array.flatten([
		attack.take_over({"file": file, "line": found.link.line}, $"someone takes over {tools}"),
		attack.link(found.link, mise.unverified(found.link.code)),
		mise.step(found.name, found.at),
		[goal.step | some goal in found.goals],
	]),
} if {
	some [file, _], ranked in _reached
	found := min(ranked)[1]
	tools := mise.named(found.tools, file)
}

_reached[[tool.link.file, {install.tool | some install in tool.installs}]] contains [rank, found] if {
	some i, job in input.jobs
	not github.disabled(job.state)
	goals := github.goals(job)
	goals != []
	some tool in input.tools
	foreign := [install | some install in tool.installs; not _own(install.source)]
	steps := [{"at": {"file": step.file, "line": step.line}, "tools": tools} |
		some step in job.steps
		tools := _installed(foreign, step, job)
		tools != set()
	]
	installed := union({step.tools | some step in steps})
	rank := array.concat(github.rank(goals), [0 - count(installed), i, tool.link.line])
	found := {"name": job.name, "goals": goals, "tools": installed, "link": tool.link, "at": steps[0].at}
}

_installed(installs, step, job) := {install |
	some root in _checkouts(job.steps, step)
	some command in _commands(step)
	some install in mise.installed(installs, _from(root, command), step.locked, _platforms(job))
}

_commands(step) := {{"text": _by_the_action(step.inputs), "folder": step.working_directory}} if {
	data.lib.github.action(step.uses) == "jdx/mise-action"
	lower(object.get(step.inputs, "install", "true")) != "false"
	object.get(step.inputs, "mise_toml", "") == ""
} else := {command | some command in step.commands}

_by_the_action(inputs) := $"mise install {object.get(inputs, "install_args", "")}"

_checkouts(steps, before) := {step.folder |
	some step in steps
	data.lib.github.action(step.uses) == "actions/checkout"
	not _later(step, before)
	regex.match(`^(\$\{\{\s*github\.repository\s*\}\})?$`, object.get(step.inputs, "repository", ""))
}

_later(step, before) if {
	step.file == before.file
	step.index > before.until
}

_from(".", command) := command

_from(root, command) := object.union(command, {"folder": "."}) if command.folder == root

_from(root, command) := object.union(command, {"folder": below}) if {
	root != "."
	startswith(command.folder, $"{root}/")
	below := trim_prefix(command.folder, $"{root}/")
}

_platforms(job) := {"linux"} if {
	job.container
} else := found if {
	found := {platform |
		some label in job.runners
		some [pattern, platform] in _runners
		regex.match(pattern, lower(label))
	}
	found != set()
} else := {"linux"}

_runners := {
	[`^ubuntu-[0-9.]+-arm$`, "linux-arm64"],
	[`^ubuntu-(latest|[0-9.]+)$`, "linux-x64"],
	[`^linux$`, "linux"],
	[`^macos`, "macos"],
	[`^windows`, "windows"],
}

_own(source) if mise.owner(source) == ["github.com", lower(input.owner)]
