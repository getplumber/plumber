# METADATA
# title: Capabilities of a job
# description: |
#   What a job is able to do, such as read secrets, from what it uses and
#   runs. Go gives each job the subjects of its provider under the name of the
#   recognizer field that reads them; a field the job doesn't have is skipped.
package lib.capabilities

# METADATA
# title: Capability that puts a job in scope
# description: |
#   The first capability of applies_to.capabilities the job has, and the tool
#   that gives it, or nothing but an empty object when the rule applies to every
#   job. The order of the list, of its recognizers and of their fields decides
#   which comes first. The scripts a job runs are searched last, with the
#   patterns of commands. A recognizer that names no tool gives the pattern that
#   matched.
in_scope(job, scripts, config) := {} if {
	config.applies_to.all_jobs
} else := found[0] if {
	fields := [field | some field in _fields; job[field] != []]
	found := [{"name": rule.name, "tool": _tool(recognizer.tool, pattern.source)} |
		some rule in config.capabilities
		rule.name in config.applies_to.capabilities
		some recognizer in rule.recognizers
		some field in fields
		some pattern in recognizer[_patterns_of(field)]
		_recognizes(pattern.regex, job, field, scripts)
	]
}

_fields := [
	"images",
	"gitlab_include_template",
	"gitlab_include_component",
	"gitlab_include_project",
	"gitlab_report_types",
	"gitlab_keywords",
	"github_actions",
	"github_permissions",
	"github_expressions",
	"commands",
	"scripts",
]

_patterns_of("scripts") := "commands"

_patterns_of(field) := field if field != "scripts"

_tool("", source) := source

_tool(tool, _) := tool if tool != ""

_recognizes(expr, job, field, _) if {
	field != "scripts"
	some subject in job[field]
	regex.match(expr, subject)
}

_recognizes(expr, job, "scripts", scripts) if {
	some path in job.scripts
	some line in scripts[path]
	regex.match(expr, line)
}
