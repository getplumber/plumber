# METADATA
# title: A workflow must not use every secret at once
# description: |
#   An expression must not turn the whole secrets context into text with
#   toJSON. The input gives each expression of a script, an env, an input, an
#   output or the secrets of a call, with its line.
package github.workflow.secrets.exported_context

# METADATA
# title: Exported secrets context
# entrypoint: true
# description: An expression has toJSON(secrets) (GH-WORKFLOW-SECRETS-3).
deny contains {
	"code": "GH-WORKFLOW-SECRETS-3",
	"file": place.file,
	"line": place.line,
	"job": place.job,
	"message": concat("", [
		$"`{text}` puts every secret that the job can read in one text, ",
		"so a single log or action can leak them all. Pass the ones it needs by name.",
	]),
} if {
	# OPA evaluates a whole rule once, but a rule looked up by key once per key.
	# regal ignore:pointless-reassignment
	texts := _texts
	some place in _places
	text := min(texts[[place.file, place.line]])
}

_places contains {"file": e.file, "line": e.line, "job": e.job} if some e in _exports

_texts[[e.file, e.line]] contains e.text if some e in _exports

_exports contains e if {
	some e in input.expressions
	regex.match(`(?i)\btojson\s*\(\s*secrets\s*\)`, e.text)
}
