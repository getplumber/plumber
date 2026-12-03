# mise-sources — the sources check of mise-en-place (#254, #678). A tool
# must be trusted (ISSUE-1013), its locked download URL must be a trusted
# registry (ISSUE-1014), a url_replacements entry must send downloads to
# a trusted URL (ISSUE-1015), and a tool option that sets a download URL
# must set a trusted one (ISSUE-1016).
#
# A tool's name is its key when the key names a backend
# ("aqua:jqlang/jq", "github:org/repo"). A shorthand ("terraform") is
# resolved by mise's registry, so its name is the `backend` of its lock
# entry, which mise keeps even when the registry later moves the tool.
#
# Fail closed: a shorthand with no matching lock entry cannot be traced to
# a backend, so it is reported, never passed. exemptPackages (tool keys)
# and exemptPaths (repository paths) are the way out for intentional
# cases. A config or lockfile that cannot be parsed stops the run before
# the policies. .tool-versions is not judged here: it is read by the
# lockfile check only (ISSUE-1009), so with that check off it is not read
# at all.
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

# The full mise name of a tool. A key with a backend prefix is its own
# name; a shorthand takes the backend of its lock entry, without any
# bracketed options.
_source(tool) := regex.replace(tool.name, `\[[^\]]*\]$`, "") if contains(tool.name, ":")

_source(tool) := regex.replace(tool.locked.backend, `\[[^\]]*\]$`, "") if {
	not contains(tool.name, ":")
	tool.locked.backend != ""
}

_matches(patterns, value) if {
	some pattern in patterns
	glob.match(lower(pattern), null, lower(value))
}

_trusted_tool(name) if _matches(_check.trustedTools, name)

# ISSUE-1013: a tool is not trusted.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	src := _source(tool)
	not _trusted_tool(src)
	finding := {
		"code":     "ISSUE-1013",
		"severity": "high",
		"message":  sprintf("Tool `%s` in `%s` is `%s`, which is not a trusted tool", [tool.name, cfg.path, src]),
		"file":     cfg.path,
		"package":  tool.name,
		"source":   src,
	}
}

# ISSUE-1013, fail closed: a shorthand whose backend no lock entry records
# cannot be traced to a tool name. When the entry itself is missing and
# the lockfile check judges the config, that check already reports it
# (ISSUE-1001 or ISSUE-1003), so this rule stays quiet and the gap is
# reported once. A config whose lockfile is unknown (its root config is
# exempt and unreadable) is not judged by the lockfile check, so it is
# reported here. An entry that exists but records no backend is always
# reported here: no other rule sees it.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	not _source(tool)
	not _missing_entry_reported(cfg, tool)
	finding := {
		"code":     "ISSUE-1013",
		"severity": "high",
		"message":  _untraced_message(cfg, tool),
		"file":     cfg.path,
		"package":  tool.name,
		"lockfile": cfg.lockfile.path,
	}
}

_untraced_message(cfg, tool) := msg if {
	tool.locked
	msg := sprintf("Tool `%s` in `%s` cannot be traced to a backend: its entry in `%s` records none", [tool.name, cfg.path, cfg.lockfile.path])
} else := sprintf("Tool `%s` in `%s` cannot be traced to a backend: no entry in `%s` records it", [tool.name, cfg.path, cfg.lockfile.path])

# The lockfile check reports this tool's missing lock entry: the check is
# on, it judges the config (not a local file, lockfiles not turned off,
# lockfile known), and the tool has no entry.
_missing_entry_reported(cfg, tool) if {
	_mise.lockfile
	not cfg.lockfileDisabled
	not cfg.lockfileUnknown
	not cfg["local"]
	not tool.locked
}

# ISSUE-1014: a trusted tool's lock entry records a download URL outside
# trustedRegistries: the URL `mise install --locked` downloads. Only
# checked when trustedRegistries is set. A tool that is not trusted is
# ISSUE-1013 alone. Configs that share a lockfile give one finding per
# lock entry and platform.
deny contains finding if {
	registries := _check.trustedRegistries
	some [cfg, tool] in _tools
	_trusted_tool(_source(tool))
	some platform in tool.locked.platforms
	platform.url
	not _matches(registries, platform.url)
	finding := {
		"code":     "ISSUE-1014",
		"severity": "high",
		"message":  sprintf("`%s` locks `%s` for `%s` from `%s`, which is not a trusted registry", [cfg.lockfile.path, tool.name, platform.platform, platform.url]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
		"platform": platform.platform,
		"value":    platform.url,
	}
}

# ISSUE-1015: a url_replacements entry sends downloads to a URL outside
# trustedReplacement. mise requests the replacement first, while the
# lockfile keeps the original URL, so ISSUE-1014 cannot see it.
deny contains finding if {
	_check
	some cfg in _configs
	some setting in cfg.sourceSettings
	setting.name == "url_replacements"
	not _matches(_check.trustedReplacement, setting.value)
	finding := {
		"code":     "ISSUE-1015",
		"severity": "high",
		"message":  sprintf("`%s` replaces download URLs with `%s`, which is not a trusted replacement", [cfg.path, setting.value]),
		"file":     cfg.path,
		"setting":  setting.name,
		"value":    setting.value,
	}
}

# ISSUE-1016: a trusted tool sets an option that points its download at a
# URL outside trustedOptions (a GitHub Enterprise api_url or an internal
# mirror listed there passes). A tool that is not trusted is ISSUE-1013
# alone.
deny contains finding if {
	_check
	some [cfg, tool] in _tools
	_trusted_tool(_source(tool))
	some opt in tool.sourceOptions
	not _matches(_check.trustedOptions, opt.value)
	finding := {
		"code":     "ISSUE-1016",
		"severity": "medium",
		"message":  sprintf("Tool `%s` in `%s` sets `%s` to `%s`, which is not a trusted option", [tool.name, cfg.path, opt.name, opt.value]),
		"file":     cfg.path,
		"package":  tool.name,
		"option":   opt.name,
		"value":    opt.value,
	}
}
