package gitlab.pipeline.authorized_runners

# METADATA
# title: Capability that puts a job in scope
# description: |
#   By job name, the first capability of applies_to.capabilities the job has,
#   and the tool that gives it. The order of the list, of its recognizers and
#   of their fields decides which comes first. The scripts a job runs are
#   searched last, with the patterns of commands. A recognizer that names no
#   tool gives the pattern that matched.
_capabilities := {job.name: found[0] |
	some job in input.jobs
	found := [{"name": rule.name, "tool": _tool(recognizer.tool, pattern.source)} |
		some rule in input.config.capabilities
		rule.name in input.config.applies_to.capabilities
		some recognizer in rule.recognizers
		some field in _fields
		some pattern in recognizer[field.patterns]
		_recognizes(pattern.regex, job, field.subjects)
	]
} if {
	not input.config.applies_to.all_jobs
}

_fields := [
	{"patterns": "images", "subjects": "images"},
	{"patterns": "gitlab_include_template", "subjects": "gitlab_include_template"},
	{"patterns": "gitlab_include_component", "subjects": "gitlab_include_component"},
	{"patterns": "gitlab_include_project", "subjects": "gitlab_include_project"},
	{"patterns": "gitlab_report_types", "subjects": "gitlab_report_types"},
	{"patterns": "gitlab_keywords", "subjects": "gitlab_keywords"},
	{"patterns": "commands", "subjects": "commands"},
	{"patterns": "commands", "subjects": "scripts"},
]

_tool("", source) := source

_tool(tool, _) := tool if tool != ""

_recognizes(expr, job, subjects) if {
	subjects != "scripts"
	some subject in job[subjects]
	regex.match(expr, subject)
}

_recognizes(expr, job, "scripts") if {
	some path in job.scripts
	some line in input.scripts[path]
	regex.match(expr, line)
}
