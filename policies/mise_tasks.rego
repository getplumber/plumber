# mise-tasks — the tasks check of mise-en-place for mise
# (#254). Every mise project (a directory holding a mise config) must
# declare the tasks the organization expects, written as
# pipelineMustIncludeComponent's requirement: DNF groups, the outer list
# OR, each inner list AND, satisfied as soon as one group is fully
# present. One finding per project that fails, carrying every group's
# missing entries, like ISSUE-417.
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

# ISSUE-1031: a project satisfies no group of the requirement.
deny contains finding if {
	_check
	groups := _check.requiredGroups
	count(groups) > 0
	some proj in input.pipeline.mise.projects
	not _path_exempt(proj.path)
	not _any_group_satisfied(proj, groups)
	missing := [_missing_in_group(proj, group) | some group in groups]
	finding := {
		"code":          "ISSUE-1031",
		"severity":      "medium",
		"message":       _message(proj, missing),
		"file":          proj.path,
		"missingGroups": missing,
	}
}

_any_group_satisfied(proj, groups) if {
	some group in groups
	count(group) > 0
	every required in group {
		_present(proj, required)
	}
}

_missing_in_group(proj, group) := [required |
	some required in group
	not _present(proj, required)
]

_present(proj, required) if {
	some task in proj.tasks
	glob.match(required, null, task.name)
}

_present(proj, required) if {
	some task in proj.tasks
	some alias in task.aliases
	glob.match(required, null, alias)
}

_message(proj, missing) := sprintf("%s%s", [_missing_text(proj, missing), _unread_text(proj)])

_missing_text(proj, missing) := msg if {
	count(missing) == 1
	msg := sprintf("`%s` does not declare the required tasks: missing %s", [proj.path, _entries_text(missing[0])])
} else := sprintf("`%s` declares no group of the required tasks: %s", [proj.path, concat(", ", [text |
	some i in numbers.range(0, count(missing) - 1)
	text := sprintf("group %d misses %s", [i + 1, _entries_text(missing[i])])
])])

_entries_text(entries) := concat(" and ", [sprintf("`%s`", [e]) | some e in entries])

_unread_text(proj) := text if {
	count(object.get(proj, "unreadIncludes", [])) > 0
	text := sprintf(" (tasks from %s were not read)", [_entries_text(proj.unreadIncludes)])
} else := ""
