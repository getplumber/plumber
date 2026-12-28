# METADATA
# title: A workflow must not turn on debug logging
# description: |
#   No env may set a forbidden debug variable, such as ACTIONS_STEP_DEBUG, to
#   true, 1 or yes, or to an expression, since its value isn't known. No script
#   may write one to $GITHUB_ENV with such a value, or with one that only the
#   run knows. A script that reads the variable, or turns it off, is fine. Go
#   gives each variable's name in upper case as its key, and the forbidden names
#   in upper case.
package github.workflow.env.debug_trace

import data.github.workflow.steps
import data.lib.debug_trace

# METADATA
# title: Debug logging on
# entrypoint: true
# description: An env or a write to $GITHUB_ENV turns on a forbidden debug variable (GH-WORKFLOW-ENV-1).
deny contains {
	"code": "GH-WORKFLOW-ENV-1",
	"file": v.file,
	"line": v.line,
	"job": v.job,
	"message": sprintf("%s sets the debug variable `%s` to %s%q%s.", [steps.subject(v), v.name, before, v.value, after]),
} if {
	some v in input.variables
	v.key in input.config.forbidden_variables
	[before, after] := _around(v.value)
}

deny contains {
	"code": "GH-WORKFLOW-ENV-1",
	"file": script.file,
	"line": steps.line(script, offset),
	"job": script.job,
	"message": $"{steps.subject(script)} writes the debug variable `{name}` to `$GITHUB_ENV`.",
} if {
	some script in input.scripts
	_writes(script.text)
	lines := split(script.text, "\n")
	some name in input.config.forbidden_variables
	some offset in _places(_statements(name, lines), lines)
}

_around(value) := ["", ""] if debug_trace.on(value)

_around(value) := ["the expression ", ", so it may be on"] if contains(value, "${{")

_statements(name, lines) := {[i, may_be_on] |
	some i, line in lines
	contains(upper(line), name)
	some m in regex.find_all_string_submatch_n(_statement, line, -1)
	upper(m[1]) == name
	may_be_on := _may_be_on(m[2], m[3])
}

_statement := `(?:^|[^\w$.{:!])(\w+)(?:(=|<<)["']?([^\s"'|;&)>\\]*))?`

_may_be_on("=", value) if {
	debug_trace.on(value)
} else := regex.match(`[$%\x60]`, value)

_may_be_on("<<", _) := true

_may_be_on("", _) := true

_places(statements, lines) := {i | some [i, true] in direct} if {
	direct := {s | some s in statements; _writes(lines[s[0]])}
	direct != set()
} else := {min(offsets)} if {
	offsets := {i | some [i, true] in statements}
	offsets != set()
}

_writes(text) if regex.match($`(?i)(?:>>?|\btee\b[^|;&\n]*|\b(?:out-file|add-content)\b[^|;\n]*)\s*{_env_file}`, text)

_env_file := `["']?(?:\$\{?GITHUB_ENV\b|\$\{?env:GITHUB_ENV\b|\$\{\{\s*github\.env\s*\}\})`
