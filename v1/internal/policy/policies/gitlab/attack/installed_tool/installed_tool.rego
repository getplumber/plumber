# METADATA
# title: A tool that mise installs runs in a pipeline
# description: |
#   mise installs the tools of the repository's config in the job, and the job
#   gives them the secrets it gets. The input gives the tools that a finding
#   says mise can't verify, the commands of each job that uses mise, and the
#   CI/CD variables of the settings. A tool of the project's own top-level
#   group isn't a third party.
package gitlab.attack.installed_tool

import data.lib.attack
import data.lib.attack.gitlab
import data.lib.attack.mise

# METADATA
# title: Paths of an installed tool
# entrypoint: true
# description: For each file and the tools a finding names, the job where they reach the most.
paths contains {
	"grade": attack.exposure,
	"title": $"If {tools} is compromised, it can use {attack.listed(found.secrets)}",
	"also": {other.link | some [_, other] in ranked},
	"steps": array.flatten([
		{"kind": "entry", "file": file, "line": found.link.line, "text": $"someone takes over {tools}"},
		attack.link(found.link, mise.unverified(found.link.code)),
		mise.step(found.name, found.at),
		[gitlab.goal(secret) | some secret in found.secrets],
	]),
} if {
	some [file, _], ranked in _reached
	found := min(ranked)[1]
	tools := mise.named(found.tools, file)
}

_reached[[tool.link.file, {install.tool | some install in tool.installs}]] contains [rank, found] if {
	some i, job in input.jobs
	secrets := sort({v.name | some v in gitlab.gets(job, input.workflow, input.variables)})
	secrets != []
	some tool in input.tools
	foreign := [install | some install in tool.installs; not _own(install.source)]
	steps := [{"at": {"file": command.file, "line": command.line}, "tools": tools} |
		some command in job.commands
		tools := mise.installed(foreign, command, job.locked, _platforms(job.tags))
		tools != set()
	]
	installed := union({step.tools | some step in steps})
	rank := [0 - count(secrets), 0 - count(installed), i, tool.link.line]
	found := {"name": job.name, "secrets": secrets, "tools": installed, "link": tool.link, "at": steps[0].at}
}

_platforms(tags) := {system} if {
	some tag in tags
	some system in ["macos", "windows"]
	contains(lower(tag), system)
} else := {"linux"}

_own(source) if {
	input.group != ""
	mise.owner(source) == [input.host, input.group]
}
