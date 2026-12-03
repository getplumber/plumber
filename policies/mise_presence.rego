# mise-presence — the presence check of mise-en-place (#678). With
# `mise.required: true`, a repository must commit at least one mise config
# outside exemptPaths. A .tool-versions file alone does not count: it is
# asdf's file, and mise never locks it.
package mise_presence

import rego.v1

_mise := input.config["mise-en-place"].mise

# Repository paths exempted from every mise check, globs with `/` as the
# separator ("examples/**").
_path_exempt(p) if {
	some pattern in _mise.exemptPaths
	glob.match(pattern, ["/"], p)
}

_configs contains cfg.path if {
	some cfg in input.pipeline.mise.configs
	not _path_exempt(cfg.path)
}

# ISSUE-1010: mise is required and the repository has no mise config.
# input.pipeline.mise is only set when the files were read: a run without
# a checkout reports the control not evaluated instead.
deny contains finding if {
	_mise.required
	input.pipeline.mise
	count(_configs) == 0
	finding := {
		"code":     "ISSUE-1010",
		"severity": "medium",
		"message":  "The repository has no mise config (`mise.toml`), so the tools CI uses are not declared or locked with mise",
		"file":     "mise.toml",
	}
}
