# mise-versions — the versions check of mise-en-place for
# mise (#254). A tool request in a mise config must not use a forbidden
# version (`latest`, `lts`, `nightly`, ...). The check reads the request as
# written in the config, where people review it: with `latest`, the
# lockfile still pins a version, but `mise lock --bump` or `mise upgrade`
# moves it with no change in the config.
#
# Fail closed: a request Plumber cannot read statically (a template, an
# empty or unquoted version) is reported too, never passed. exemptPackages
# (tool keys) and exemptPaths (repository paths) are the way out for
# intentional cases. A config that cannot be parsed stops the run before
# the policies. .tool-versions is not judged here: it is read by the
# lockfile check only (ISSUE-1009), so with that check off it is not read
# at all.
package mise_versions

import rego.v1

_mise := input.config["mise-en-place"].mise

_check := _mise.versions

# Tool keys exempted from every mise check, globs allowed.
_exempt(name) if {
	some pattern in _mise.exemptPackages
	glob.match(pattern, null, name)
}

# Repository paths exempted from every mise check, globs with `/` as the
# separator ("examples/**").
_path_exempt(p) if {
	some pattern in _mise.exemptPaths
	glob.match(pattern, ["/"], p)
}

# The tool requests under check: those of configs outside exemptPaths, for
# tools not in exemptPackages.
_requests contains [cfg, tool] if {
	some cfg in input.pipeline.mise.configs
	not _path_exempt(cfg.path)
	some tool in cfg.tools
	not _exempt(tool.name)
}

_forbidden(request) if {
	some pattern in _check.forbiddenVersions
	glob.match(pattern, null, request)
}

# ISSUE-1011: a tool request uses a forbidden version. One finding per
# request, however many patterns it matches.
deny contains finding if {
	_check
	some [cfg, tool] in _requests
	not tool.unreadable
	_forbidden(tool.request)
	finding := {
		"code":     "ISSUE-1011",
		"severity": "high",
		"message":  sprintf("Tool `%s` in `%s` requests the forbidden version `%s`", [tool.name, cfg.path, tool.request]),
		"file":     cfg.path,
		"package":  tool.name,
		"request":  tool.request,
	}
}

# ISSUE-1012, fail closed: a request Plumber cannot read statically (a
# template, an empty or unquoted version). It cannot be checked against
# forbiddenVersions, so it is reported, never passed.
deny contains finding if {
	_check
	some [cfg, tool] in _requests
	tool.unreadable
	finding := {
		"code":     "ISSUE-1012",
		"severity": "high",
		"message":  sprintf("Tool `%s` = `%s` in `%s` cannot be read statically because %s", [tool.name, tool.request, cfg.path, tool.unreadable]),
		"file":     cfg.path,
		"package":  tool.name,
		"request":  tool.request,
	}
}
