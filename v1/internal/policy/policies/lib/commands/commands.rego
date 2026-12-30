# METADATA
# title: Commands
# description: Whether a command runs the files of the repository, only looks like it does, or runs none of them.
package lib.commands

# METADATA
# description: One of the commands runs what is in the repository's files, such as a build or its tests.
runs_code(commands) if {
	some command in commands
	not only_looks_like_running(command)
	regex.match(_runs, command)
}

# METADATA
# description: The command only looks like it runs the files of the repository.
only_looks_like_running(command) if {
	some pattern in _safe_options
	regex.match(pattern, command)
}

_safe_options := {
	`\s(-g|--global|--version|--help)(\s|$)`,
	`\s(ci|i|install|add)\s+(.*\s)?--ignore-scripts(\s|$)`,
	`yarn\s+(-.*\s)?--ignore-scripts(\s|$)`,
	`/activate(\s|$)`,
	`\b(node|perl|ruby)\s+(-\S+\s+)*-[a-z]*e(\s|$)`,
}

# METADATA
# description: What can come before the name of a command.
wrappers := `(?:(?:sudo|env|exec|command|nohup|time|xvfb-run|timeout\s+\S+|-\S+|\w+=\S*)\s+)*`

_runs := $"^{wrappers}(?:{concat("|", _commands)})"

# METADATA
# description: The options of mise that come before the name of its command.
mise_options := `(?:(?:-C|--cd|-E|--env|-j|--jobs|-o|--output|-t|--tool|-s|--shell|--log-level)[ =]\S+\s+|-\S+\s+)*`

_commands := {
	`[\w.-]+/\S`,
	`(npm|pnpm|yarn|bun)\s+(ci|i|install|add|t|tst|test|run|run-script|start|exec|pack|publish|build|lint|dlx|x|turbo)\b`,
	`(yarn|npx|bunx)(\s|$)`,
	`(make|just|task|mvn|gradle|sbt|ant|rake|tox|nox|pytest|bazel|cmake|pre-commit)(\s|$)`,
	$`mise\s+{mise_options}(install|run|exec|use|bootstrap|watch|i|r|x|u|w|(tasks?|t)\s+(run|r))\b`,
	`go\s+(test|generate)\b`,
	`go\s+run\s+[^@]+$`,
	`cargo\s+(build|test|run|check|clippy|bench|publish)\b`,
	`cargo\s+install\s+(.*\s)?--path\b`,
	`(source|\.)\s+[\w.-]`,
	`dotnet\s+(build|test|run|restore|publish|pack)\b`,
	`(bundle|composer)\s+(install|exec|update)\b`,
	`(poetry|uv|hatch|pdm|pipenv)\s+(install|run|sync|build)\b`,
	`(python3?\s+-m\s+)?pip3?\s+install\s+(.*\s)?(\.|-e|-r)`,
	`(python3?|node|bash|sh|ruby|php|perl|deno\s+run)\s+(-[^m\s]\S*\s+)*[\w.-]([\w./-]*\.\w+|[\w.-]*/[\w./-]+)(\s|$)`,
	`python3?\s+-m\s+(pytest|build|tox|unittest)\b`,
	`docker\s+(build|compose|buildx\s+(build|bake))\b`,
	`(terraform|tofu)\s+(init|plan|apply|test)\b`,
}

# METADATA
# description: None of the commands runs the repository's files.
harmless(commands) if every command in commands {
	regex.match(_quiet, command)
}

_quiet := concat("", [
	`^(echo|printf|set|git|gh|exit|cd|mkdir|ls|cat|cp|mv|rm|grep|jq|curl|test|sleep|date`,
	`|\[|:|true|false|read|return|break|continue|shift)(\s|$)`,
])
