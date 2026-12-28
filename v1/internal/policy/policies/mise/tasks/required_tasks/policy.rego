# METADATA
# title: Every project must declare the required tasks
# description: |
#   A mise project is a folder with a mise config. It offers the tasks of that
#   config, of the files its includes name, and those of every parent folder.
#   The settings of a project can drop some: `task.skip` by name, and
#   `task.disable_paths` by file. Excludes, disable_paths and the includes come
#   as globs from the root of the repository. A folder uses its own includes
#   and excludes, or those that includes_from and excludes_from name when they
#   cascade. unread marks a folder whose config couldn't be read, so its tasks
#   are unknown, and an include that couldn't be read whole: only the tasks
#   that were read count. An exclude that can't be resolved could cover every
#   task of the includes, so none of them counts.
package mise.tasks.required_tasks

import data.mise.exempt

# METADATA
# title: Required tasks missing
# entrypoint: true
# description: A project declares no task for some of the required patterns (MISE-TASKS-1).
deny contains {
	"code": "MISE-TASKS-1",
	"file": project.config,
	"line": 0,
	"message": concat("", [
		$"`{project.config}` doesn't declare the required tasks: ",
		$"missing {_names(missing)}.{_unread(project.folders)}",
	]),
} if {
	some project in input.projects
	not exempt.path(input.config.exempt_paths, project.config)
	every name in project.folders {
		not input.folders[name].unread
	}
	missing := [required |
		some required in input.config.required
		not _declared(project.folders, required)
	]
	missing != []
}

_declared(folders, required) if {
	some name in folders
	some task in _offered[name][required]
	not _dropped(folders, task)
}

_offered[name][required] contains task if {
	some name, folder in input.folders
	some required in input.config.required
	some task in folder.tasks
	_named(required, task)
}

_offered[name][required] contains task if {
	some name, folder in input.folders
	some include in input.folders[folder.includes_from].includes
	some required, tasks in _included[include.glob]
	from := input.folders[folder.excludes_from]
	not from.excludes_unread
	some task in tasks
	not _covered(from.excludes, task.files)
}

_included[include][required] contains task if {
	some include, tasks in input.includes
	some required in input.config.required
	some task in tasks
	_named(required, task)
}

_named(required, task) if glob.match(required, null, task.name)

_named(required, task) if {
	some alias in task.alias
	glob.match(required, null, alias)
}

_dropped(folders, task) if {
	some name in folders
	task.name in input.folders[name].skip
}

_dropped(folders, task) if {
	some name in folders
	_covered(input.folders[name].disable_paths, task.files)
}

_covered(patterns, files) if {
	some pattern in patterns
	some file in files
	glob.match(pattern, ["/"], file)
}

_unread(folders) := $" Tasks from {_names(includes)} weren't read." if {
	includes := sort({include | some name in folders; some include in _unread_includes[name]})
	includes != []
	count(includes) <= 5
} else := $" Tasks from {_names(first)} and {count(includes) - 5} other includes weren't read." if {
	includes := sort({include | some name in folders; some include in _unread_includes[name]})
	first := array.slice(includes, 0, 5)
	first != []
} else := ""

_unread_includes[name] contains include.name if {
	some name, folder in input.folders
	some include in input.folders[folder.includes_from].includes
	include.unread
}

_unread_includes[name] contains include.name if {
	some name, folder in input.folders
	input.folders[folder.excludes_from].excludes_unread
	some include in input.folders[folder.includes_from].includes
}

_names(names) := concat(" and ", [$"`{name}`" | some name in names])
