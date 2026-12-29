# METADATA
# title: Scripts must not contain text that an outsider writes
# description: |
#   GitHub replaces an expression of a script before the shell runs, so the
#   text it gives becomes code. The input gives each line of a script with
#   its expressions, what each one can hold, followed through env, step
#   outputs and job outputs, and the events that run each file. toJSON in a
#   quoted heredoc is safe: the first keeps the text on one line, the second
#   stops the shell from expanding it. A value that a script passes on after
#   it replaced some characters isn't reported, since it may be cleaned.
package github.workflow.run.script_injection

import data.github.workflow.run.free_text

# METADATA
# title: Script injection
# entrypoint: true
# description: A script contains an expression whose text an outsider writes (GH-WORKFLOW-RUN-1).
deny contains {
	"code": "GH-WORKFLOW-RUN-1",
	"file": line.file,
	"line": line.line,
	"job": line.job,
	"ref": found.ref,
	"refs": {f.ref | some f in written},
	"conditions": free_text.shared_conditions(written),
	"message": concat("", [
		$"{free_text.described(found)} is put in the script as code, ",
		"so whoever writes its text can run commands.",
	]),
} if {
	some line in input.lines
	written := {{"text": e.text, "ref": source.ref, "when": source.conditions} |
		some e in line.expressions
		some source in e.sources
		free_text.written_by_outsiders(source.ref, object.get(input.events, line.file, []))
		not "replaced" in source.transforms
		not _data(source.transforms, e.quoted_heredoc)
	}
	found := min(written)
}

_data(transforms, true) if "json" in transforms
