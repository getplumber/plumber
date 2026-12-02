# mise-sources — the sources check of mise-en-place for
# mise (#254). Tools must come from an authorized backend, the config must
# not redirect where mise fetches from, and a tool on an authorized
# backend must not override its download location.
#
# A tool's source is its key when the key names a backend
# ("aqua:jqlang/jq", "github:org/repo"). A shorthand ("terraform") is
# resolved by mise's registry, so its source is the `backend` of its lock
# entry, which mise keeps even when the registry later moves the tool.
#
# Fail closed: a shorthand with no matching lock entry cannot be traced to
# a source, so it is reported, never passed. exemptPackages (tool keys)
# and exemptPaths (repository paths) are the way out for intentional
# cases. A config or lockfile that cannot be parsed stops the run before
# the policies.
package mise_sources

import rego.v1

_mise := input.config["mise-en-place"].mise

_check := _mise.sources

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

_configs contains cfg if {
	some cfg in input.pipeline.mise.configs
	not _path_exempt(cfg.path)
}

# The tools under check: those of configs outside exemptPaths, for tools
# not in exemptPackages.
_tools contains [cfg, tool] if {
	some cfg in _configs
	some tool in cfg.tools
	not _exempt(tool.name)
}

# The backend a tool comes from. A key with a backend prefix is its own
# source; a shorthand takes the backend of its lock entry, without any
# bracketed options.
_source(tool) := tool.name if contains(tool.name, ":")

_source(tool) := regex.replace(tool.locked.backend, `\[[^\]]*\]$`, "") if {
	not contains(tool.name, ":")
	tool.locked.backend != ""
}

_authorized_source(src) if {
	some pattern in _check.authorizedSources
	glob.match(lower(pattern), null, lower(src))
}

_authorized_registry(url) if {
	some pattern in _check.authorizedRegistries
	glob.match(lower(pattern), null, lower(url))
}

# ISSUE-1021: a tool comes from a backend that is not authorized.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	src := _source(tool)
	not _authorized_source(src)
	finding := {
		"code":     "ISSUE-1021",
		"severity": "high",
		"message":  sprintf("Tool `%s` in `%s` comes from `%s`, which is not an authorized source", [tool.name, cfg.path, src]),
		"file":     cfg.path,
		"package":  tool.name,
		"source":   src,
	}
}

# ISSUE-1021, fail closed: a shorthand whose backend no lock entry records
# cannot be traced to a source. When the entry itself is missing and the
# lockfile check judges the config, that check already reports it
# (ISSUE-1001 or ISSUE-1003), so this rule stays quiet and the gap is
# reported once. A config whose lockfile is unknown (its root config is
# exempt and unreadable) is not judged by the lockfile check, so it is
# reported here. An entry
# that exists but records no backend is always reported here: no other
# rule sees it.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	not _source(tool)
	not _missing_entry_reported(cfg, tool)
	finding := {
		"code":     "ISSUE-1021",
		"severity": "high",
		"message":  _untraced_message(cfg, tool),
		"file":     cfg.path,
		"package":  tool.name,
		"lockfile": cfg.lockfile.path,
	}
}

_untraced_message(cfg, tool) := msg if {
	tool.locked
	msg := sprintf("Tool `%s` in `%s` cannot be traced to a source: its entry in `%s` records no backend", [tool.name, cfg.path, cfg.lockfile.path])
} else := sprintf("Tool `%s` in `%s` cannot be traced to a source: no entry in `%s` records its backend", [tool.name, cfg.path, cfg.lockfile.path])

# The lockfile check reports this tool's missing lock entry: the check is
# on, it judges the config (not a local file, lockfiles not turned off),
# and the tool has no entry.
_missing_entry_reported(cfg, tool) if {
	_mise.lockfile
	not cfg.lockfileDisabled
	not cfg.lockfileUnknown
	not cfg["local"]
	not tool.locked
}

# ISSUE-1021 for .tool-versions, which mise reads but never locks. A tool
# key with a backend is judged like a config's. A shorthand can't be
# traced to a source; with the lockfile check on it is ISSUE-1009 already.
deny contains finding if {
	_check
	some entry in input.pipeline.mise.toolVersions
	not _exempt(entry.name)
	not _path_exempt(entry.path)
	contains(entry.name, ":")
	src := regex.replace(entry.name, `\[[^\]]*\]$`, "")
	not _authorized_source(src)
	finding := {
		"code":     "ISSUE-1021",
		"severity": "high",
		"message":  sprintf("Tool `%s` in `%s` comes from `%s`, which is not an authorized source", [entry.name, entry.path, src]),
		"file":     entry.path,
		"package":  entry.name,
		"source":   src,
	}
}

deny contains finding if {
	_check
	not _mise.lockfile
	some entry in input.pipeline.mise.toolVersions
	not _exempt(entry.name)
	not _path_exempt(entry.path)
	not contains(entry.name, ":")
	finding := {
		"code":     "ISSUE-1021",
		"severity": "high",
		"message":  sprintf("Tool `%s` in `%s` cannot be traced to a source: mise never locks .tool-versions", [entry.name, entry.path]),
		"file":     entry.path,
		"package":  entry.name,
	}
}

# ISSUE-1022: a setting, a [plugins] entry or an [env] index variable
# redirects fetching to a URL that is not an authorized registry.
deny contains finding if {
	_check
	some cfg in _configs
	some setting in cfg.sourceSettings
	not _authorized_registry(setting.value)
	finding := {
		"code":     "ISSUE-1022",
		"severity": "high",
		"message":  sprintf("`%s` sets `%s` to `%s`, which is not an authorized registry", [cfg.path, setting.name, setting.value]),
		"file":     cfg.path,
		"setting":  setting.name,
		"value":    setting.value,
	}
}

# ISSUE-1023: a tool on an authorized backend overrides where it is
# downloaded from, with a URL outside authorizedRegistries (a GitHub
# Enterprise api_url or an internal mirror listed there passes). A tool on
# an unauthorized backend is ISSUE-1021 alone.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	_authorized_source(_source(tool))
	some opt in tool.sourceOptions
	not _authorized_registry(opt.value)
	finding := {
		"code":     "ISSUE-1023",
		"severity": "medium",
		"message":  sprintf("Tool `%s` in `%s` overrides its download location with `%s` = `%s`", [tool.name, cfg.path, opt.name, opt.value]),
		"file":     cfg.path,
		"package":  tool.name,
		"option":   opt.name,
		"value":    opt.value,
	}
}
