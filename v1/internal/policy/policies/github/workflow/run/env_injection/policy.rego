# METADATA
# title: Scripts must not write an outsider's text to the environment
# description: |
#   $GITHUB_ENV and $GITHUB_PATH set the variables and the PATH of the next
#   steps. The input gives each write to one of them, with the values its
#   command reads and what each one can hold. A value put in the script by an
#   expression can add a variable of its own. A shell variable needs a line
#   break to do so in $GITHUB_ENV, but in $GITHUB_PATH any text is a folder
#   to run commands from. A value isn't reported when it is in JSON or in
#   base64, nor in $GITHUB_ENV when the script replaced its line breaks or
#   wrote it between two random delimiters.
package github.workflow.run.env_injection

import data.github.workflow.run.free_text

# METADATA
# title: Environment injection
# entrypoint: true
# description: A script writes text of an outsider to $GITHUB_ENV or $GITHUB_PATH (GH-WORKFLOW-RUN-2).
deny contains {
	"code": "GH-WORKFLOW-RUN-2",
	"file": write.file,
	"line": write.line,
	"job": write.job,
	"ref": found.ref,
	"refs": {f.ref | some f in written},
	"conditions": free_text.shared_conditions(written),
	"message": concat("", [
		$"The script writes {free_text.described(found)} to `${write.target}`, ",
		$"so whoever writes its text can change the {_changes[write.target]} of the next steps.",
	]),
} if {
	some write in input.writes
	written := {{"text": value.text, "ref": source.ref, "when": source.conditions} |
		some value in write.values
		some source in value.sources
		_reaches(write.target, value.inlined, source)
		free_text.written_by_outsiders(source.ref, object.get(input.events, write.file, []))
	}
	found := min(written)
}

_changes := {"GITHUB_ENV": "variables", "GITHUB_PATH": "`PATH`"}

_reaches(_, true, source) if not "json" in source.transforms

_reaches("GITHUB_PATH", false, source) if {
	every transform in source.transforms {
		not transform in {"json", "base64"}
	}
}

_reaches("GITHUB_ENV", false, source) if {
	free_text.several_lines(source.ref)
	every transform in source.transforms {
		not transform in {"json", "base64", "one_line", "randomly_delimited"}
	}
}
