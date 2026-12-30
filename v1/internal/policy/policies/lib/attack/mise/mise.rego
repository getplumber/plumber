# METADATA
# title: What the attack paths of mise share
# description: |
#   Whether a command makes mise install a tool. `mise run` and `mise exec`
#   install the missing tools of the folder they run in, and of the folders
#   above. A command that names its tools installs only these. With --locked,
#   mise fails when the lockfile can't verify a tool, so nothing is installed.
#   The tool `*` is any tool, to ask whether a job installs one.
package lib.attack.mise

# METADATA
# description: The tools of a finding that the command installs, with the job's MISE_LOCKED and platforms.
installed(installs, command, lock, platforms) := {install |
	_installs(command.text)
	not locked(object.get(command, ["env", "MISE_LOCKED"], lock))
	some install in installs
	_below(command.folder, install.project)
	_asked(command.text, install.tool)
	_for(install.platforms, platforms)
}

# METADATA
# description: The value of MISE_LOCKED turns the locked mode on.
locked(value) if lower(value) in {"1", "true", "yes", "y", "on"}

# METADATA
# description: The owner of a tool that comes from a repository, with the host.
owner(source) := [_hosts[found[1]], found[2]] if {
	found := regex.find_all_string_submatch_n(`^(github|ubi|aqua|gitlab):([^/]+)/`, lower(source), 1)[0]
}

# METADATA
# description: The tools in the title of a path.
named(installs, file) := $"`{names[0]}`" if {
	names := _tools(installs)
	count(names) == 1
} else := $"one of the {count(_tools(installs))} mise tools of `{file}`"

# METADATA
# description: What the finding says about the download.
unverified(code) := "the lockfile has no checksum for it, so mise can't verify the download" if {
	code in {"MISE-LOCKFILE-5", "MISE-LOCKFILE-6"}
} else := "no lockfile entry says what to expect, so mise can't verify the download"

_tools(installs) := [name | some name in {install.tool | some install in installs}]

# METADATA
# description: The step of a path that installs the tool.
step(job, at) := {"kind": "link", "file": at.file, "line": at.line, "text": $"the job `{job}` installs it with mise"}

_hosts := {"github": "github.com", "ubi": "github.com", "aqua": "github.com", "gitlab": "gitlab.com"}

_start := $`^{data.lib.commands.wrappers}(?:\S*/)?mise\s+{data.lib.commands.mise_options}`

_task := `(?:run|r|watch|w|(?:tasks?|t)\s+(?:run|r))`

_installing := $`{_start}(?:install|i|exec|x|bootstrap|{_task})(?:\s|$)`

_naming_tools := $`{_start}(?:install|i|exec|x)(?:\s|$)`

_running_a_task := $`{_start}{_task}\s+{data.lib.commands.mise_options}`

_options_with_value := `\s(?:-j|--jobs|-C|--cd|-E|--env|--log-level|--minimum-release-age|--before|--shared)\s+\S+`

_installs(command) if {
	regex.match(_installing, command)
	not regex.match(`\s(?:--(?:locked|skip-tools|dry-run|dry-run-code)|-n)\s`, _of_mise($"{command} "))
}

_of_mise(command) := regex.find_n(_running_a_task, command, 1)[0] if {
	regex.match(_running_a_task, command)
} else := _without_the_program(command)

_without_the_program(command) := regex.replace(command, `(?s)\s(?:--|-c|--command)(?:[\s=].*|$)`, " ")

_asked(command, _) if _names(command) == set()

_asked(command, tool) if _alias(tool) in _names(command)

_asked(_, "*")

_names(command) := {_alias(name) |
	regex.match(_naming_tools, command)
	rest := regex.replace(_without_the_program(command), _naming_tools, " ")
	some word in split(regex.replace(rest, _options_with_value, ""), " ")
	regex.match(`^[^-\s]`, word)
	name := regex.replace(word, `(.)@[^@/]*$`, "$1")
}

_alias(name) := object.get({"nodejs": "node", "golang": "go", "dotnet-core": "dotnet"}, short, short) if {
	short := trim_prefix(name, "core:")
}

_below(folder, "") if not regex.match(`^([/$~]|\.\.(/|$))`, folder)

_below(folder, project) if folder == project

_below(folder, project) if {
	project != ""
	startswith(folder, $"{project}/")
}

_for([], _)

_for(tool, job) if {
	some a in tool
	some b in job
	_same(split(a, "-"), split(b, "-"))
}

_same(tool, job) if {
	known := min({2, count(tool), count(job)})
	array.slice(tool, 0, known) == array.slice(job, 0, known)
}
