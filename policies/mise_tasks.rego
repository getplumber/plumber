# mise-tasks — the tasks check of mise-en-place (#254, #678). Every mise
# project (a directory holding a mise config) must declare each task of
# `required`. One finding per project that misses any, naming them.
#
# The collector (packagemanager/mise) lists the tasks mise offers in each
# project: [tasks.<name>] tables, TOML task files, executable file tasks
# of the task directories, and those of every parent directory. A
# required entry matches a task name or alias, globs allowed (`lint:*`).
#
# Fail closed: tasks from a remote (git::, oci::, zip::) or templated
# include are not read, so they never satisfy a requirement; the finding
# names the includes that were not read. exemptPaths is the way out.
package mise_tasks

import rego.v1

_mise := input.config["mise-en-place"].mise

_check := _mise.tasks

# Repository paths exempted from every mise check, globs with `/` as the
# separator ("examples/**").
_path_exempt(p) if {
	some pattern in _mise.exemptPaths
	glob.match(pattern, ["/"], p)
}

# ISSUE-1017: a project misses at least one required task.
deny contains finding if {
	_check
	some proj in input.pipeline.mise.projects
	not _path_exempt(proj.path)
	missing := [required |
		some required in _check.required
		not _present(proj, required)
	]
	count(missing) > 0
	finding := {
		"code":     "ISSUE-1017",
		"severity": "medium",
		"message":  sprintf("`%s` does not declare the required tasks: missing %s%s", [proj.path, _entries_text(missing), _unread_text(proj)]),
		"file":     proj.path,
		"missing":  missing,
	}
}

_present(proj, required) if {
	some task in proj.tasks
	glob.match(required, null, task.name)
}

_present(proj, required) if {
	some task in proj.tasks
	some alias in task.aliases
	glob.match(required, null, alias)
}

_entries_text(entries) := concat(" and ", [sprintf("`%s`", [e]) | some e in entries])

_unread_text(proj) := text if {
	count(object.get(proj, "unreadIncludes", [])) > 0
	text := sprintf(" (tasks from %s were not read)", [_entries_text(proj.unreadIncludes)])
} else := ""
