# METADATA
# title: Scripts must not run a dangerous variable as shell code
# description: |
#   A script line that hands its text back to a shell (eval, sh -c, envsubst
#   piped to a shell, xargs sh, source or a dot) must not expand a variable
#   that a merge request author or a branch name controls. Comment and blank
#   lines of a block are left out first. A block that matches an allowed
#   pattern is left out.
package gitlab.ci.script.unsafe_variable_expansion

# METADATA
# title: Unsafe variable expansion
# entrypoint: true
# description: A script line re-parses a dangerous variable through a shell (GL-CI-SCRIPT-1).
deny contains {
	"code": "GL-CI-SCRIPT-1",
	"file": script.file,
	"line": script.line + _offset(script.text, name),
	"job": script.job,
	"refs": [name],
	"message": sprintf("Job `%s` expands `$%s` in a script line: `%s`.", [script.job, name, trim_space(script.text)]),
} if {
	some script in input.scripts
	code := _code(script.text)
	_reparses(code)
	not _allowed(script.text)
	some name in input.config.dangerous_variables
	_uses(code, name)
}

_reparse_patterns := [
	`\beval\b`,
	`\b(sh|bash|dash|zsh|ksh)\s+-c\b`,
	`\benvsubst\b.*\|\s*(sh|bash|dash|zsh)`,
	`\bxargs\s+(sh|bash)\b`,
	`\bsource\b`,
	`^\s*\.(\s|$)`,
]

_reparses(text) if {
	some pattern in _reparse_patterns
	regex.match(pattern, text)
}

_uses(text, name) if regex.match($`\$(\{{name}}|{name}($|[^a-zA-Z0-9_]))`, text)

_allowed(text) if {
	some pattern in input.config.allowed_patterns
	regex.match(pattern, text)
}

_code(text) := concat("\n", [line | some line in split(text, "\n"); _command(line)])

_command(line) if {
	text := trim_space(line)
	text != ""
	not startswith(text, "#")
}

_offset(text, name) := min({i | some i, line in split(text, "\n"); _command(line); _uses(line, name)})
