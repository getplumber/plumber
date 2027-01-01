# METADATA
# title: Scripts must not contain text that an outsider writes
# description: |
#   GitHub replaces an expression of a script before the shell runs, so the
#   text it gives becomes code. The input gives each line of a script with
#   its expressions, what each one can hold, followed through env, step
#   outputs, job outputs and the inputs of a called file, and the events that
#   run each file. The script of actions/github-script is JavaScript, and
#   counts too. toJSON is safe where the script takes it as data: in a quoted
#   heredoc of a shell, or outside any string of JavaScript when no shell script
#   passed it on, since a shell can remove its quotes. A value that a script
#   passes on after it replaced some characters isn't reported, since it may be
#   cleaned.
package github.workflow.run.script_injection

import data.github.workflow.run.free_text
import data.lib.github

# METADATA
# title: Script injection
# entrypoint: true
# description: A script contains an expression whose text an outsider writes (GH-WORKFLOW-RUN-1).
deny contains {
	"code": "GH-WORKFLOW-RUN-1",
	"file": line.file,
	"line": line.line,
	"job": line.job,
	"texts": {github.text(f) | some f in written},
	"message": concat("", [
		$"{free_text.described(found)} is put in the script as code, ",
		"so whoever writes its text can run commands.",
	]),
} if {
	some line in input.lines
	written := {{"text": e.text, "ref": source.ref, "conditions": source.conditions, "via": github.via(source)} |
		some e in line.expressions
		some source in e.sources
		free_text.written_by_outsiders(source.ref, source.events)
		not "replaced" in source.transforms
		{t | some t in e.safe_as; t in source.transforms} == set()
	}
	found := min(written)
}
