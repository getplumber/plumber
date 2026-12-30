# METADATA
# title: Actions must not run remote code that can change
# description: |
#   An action must not run what it fetches from a ref that can move without a
#   checksum or signature check next to it, nor run what it decodes: a commit
#   SHA on the action doesn't pin that code. The action this repository
#   publishes is judged like the ones it uses. An action gets one finding, for
#   the worst thing its source shows. GitHub's own actions are trusted.
package github.workflow.uses.mutable_remote_code

import data.github.workflow.uses.references
import data.lib.scripts

# METADATA
# title: Remote code that can change
# entrypoint: true
# description: |
#   The source of an action runs remote code that can change (GH-WORKFLOW-USES-8),
#   decodes code and runs it (GH-WORKFLOW-USES-9), or isn't read whole (GH-WORKFLOW-USES-10).
deny contains object.union(_place(action.place, worst.found), {
	"code": worst.code,
	"message": $"{action.subject} {worst.text}",
	"refs": _refs(worst.code, action),
	"missing": worst.missing,
}) if {
	some action in _actions
	worst := _worst(action.source)
}

_worst(source) := {
	"code": "GH-WORKFLOW-USES-9", "found": found,
	"text": $"decodes code and runs it: {_shown(found)}.", "missing": "",
} if {
	found := _first(_hidden(source.commands))
} else := {
	"code": "GH-WORKFLOW-USES-8", "found": found,
	"text": $"runs remote code that can change: {_shown(found)}. No commit SHA pins that code.",
	"missing": _missing(_mutable(source)),
} if {
	found := _first(_mutable(source))
} else := {
	"code": "GH-WORKFLOW-USES-10", "found": {"file": file, "line": 1},
	"text": $"can't be verified: `{file}` isn't read.", "missing": "",
} if {
	file := min(source.unread)
}

_actions contains {
	"source": input.sources[ref.key],
	"subject": $"{references.subject(ref)}, whose source",
	"refs": [ref.uses],
	"place": {"file": ref.file, "line": ref.line, "job": ref.job},
} if {
	some ref in input.references
	not references.official(ref.owner)
}

_actions contains {"source": input.own, "subject": "The action this repository publishes", "refs": [], "place": {}}

_place(place, found) := object.union({"file": found.file, "line": found.line, "job": ""}, place)

_first(found) := {"file": file, "line": line, "text": text} if {
	[file, line, text] := min({[f.file, f.line, f.text] | some f in found})
}

_refs(code, action) := array.concat(action.refs, sort(addresses)) if {
	code == "GH-WORKFLOW-USES-8"
	addresses := {address |
		some found in _mutable(action.source)
		some address in object.get(found, "images", scripts.downloads(object.get(found, "command", "")))
	}
} else := []

_missing(found) := tool if {
	tools := {object.get(f, "missing", "") | some f in found}
	count(tools) == 1
	some tool in tools
} else := ""

_shown(found) := $"`{found.text}` ({found.file}#L{found.line})"

_hidden(commands) := {command |
	some command in commands
	command.how == "decoded"
}

_mutable(source) := {command |
	some command in source.commands
	_changes(command)
	not regex.match(_verification, command.around)
} | {image |
	image := _moving_image(source.image)
}

_changes(command) if {
	command.how == "piped"
	not regex.match(_pinned_url, command.command)
	not _local(command.script)
}

_changes(command) if {
	command.how in {"script", "saved"}
	some ref in command.refs
	ref in _moving_refs
}

_moving_refs := {
	"main", "master", "HEAD", "develop", "trunk", "latest", "stable", "release", "dev",
	"edge", "nightly", "canary", "next", "snapshot",
}

_pinned_url := `(?i)/(?:[0-9a-f]{40}|refs/tags/|releases/download/|v?\d+(?:\.\d+)+)/`

_local(script) if {
	script != ""
	not contains(script, "://")
}

_verification := concat("", [
	`(?i)\b(?:sha(?:256|512)sum\s+(?:-c|--check)|shasum\s+-a\s+(?:256|512)|openssl\s+dgst\s+-sha(?:256|512)|`,
	`cosign\s+verify|gpg\s+--verify|--checksum\b|slsa-verifier\s+verify)`,
])

_moving_image(image) := {"file": image.file, "line": image.line, "text": image.uses, "images": [image.uses]} if {
	image.digest == ""
	not regex.match(`^v?\d+(?:\.\d+)*$`, image.tag)
}
