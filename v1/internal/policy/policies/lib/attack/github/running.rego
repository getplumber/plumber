package lib.attack.github

import data.lib.github

# METADATA
# description: |
#   The first step that runs what is in the folder, with what may stop it. A
#   step that surely runs it comes first, then one that starts after `start`.
running_step(start, steps, place, key) := [doubts, at] if {
	[_, _, _, doubts, at] := min({[count(stops), step.index < start, i, stops, {"file": step.file, "line": step.line}] |
		some i, step in steps
		github.passes(key, step.conditions)
		stops := array.concat(guards(step, step.conditions, key), _doubts(step, place))
	})
}

_doubts(step, place) := [] if {
	github.runs_from(step, place)
} else := [barrier(step.file, step.line, "nothing proves that this step runs their code")] if {
	not _harmless(step)
}

_harmless(step) if {
	step.uses == ""
	step.parsed
	data.lib.commands.harmless([command.text | some command in step.commands])
}

_harmless(step) if regex.match(_quiet_actions, github.action(step.uses))

_harmless(step) if {
	github.action(step.uses) == "actions/github-script"
	script := regex.replace(object.get(step.inputs, "script", ""), _own_modules, "")
	not regex.match(`\b(require|import|exec|execSync|spawn|spawnSync|eval)\b`, script)
}

_own_modules := `require\(["'](node:)?(fs|path|os|util|url|crypto)(/promises)?["']\)`

_quiet_actions := concat("", [
	`^(actions/(checkout|cache|setup-[\w-]+|upload-artifact|download-artifact|labeler`,
	`|create-github-app-token)(/.*)?|dependabot/fetch-metadata)$`,
])
