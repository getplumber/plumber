# mise-lockfile — the lockfile check of mise-en-place for
# mise (#254). Every committed mise config that declares tools must have
# its lockfile committed, every tool request must have a matching lock
# entry (its `specifiers` contain the request), and every locked download
# must carry a checksum. A recorded provenance must be of a trusted kind.
# Opt-in: provenance per backend, required platforms, a minimum lockfile
# format.
#
# Fail closed: a request Plumber cannot read statically (a template) or a
# format 0 lockfile (no specifiers) is reported as not locked, never
# passed. A mise file that cannot be read or parsed stops the run before
# the policies, so every file here was read. exemptPackages (tool keys)
# and exemptPaths (repository paths) are the way out for intentional
# cases.
#
# The collector (packagemanager/mise) pairs each config with its lockfile
# and resolves the matching lock entry; the rules only judge.
package mise_lockfile

import rego.v1

_mise := input.config["mise-en-place"].mise

_check := _mise.lockfile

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

# The configs under check: those outside exemptPaths.
# A local config (*.local.toml) is personal and never paired with a
# lockfile by this check; the sources and versions checks judge it.
_configs contains cfg if {
	some cfg in input.pipeline.mise.configs
	not _path_exempt(cfg.path)
	not cfg["local"]
}

# A config whose tools are all exempt asserts nothing to lock.
_declares_tools(cfg) if {
	some tool in cfg.tools
	not _exempt(tool.name)
}

# ISSUE-1001: a config declares tools and its lockfile is not committed.
deny contains finding if {
	_check
	some cfg in _configs
	_declares_tools(cfg)
	not cfg.lockfileDisabled
	not cfg.lockfile.present
	not cfg.lockfileUnknown
	finding := {
		"code":     "ISSUE-1001",
		"severity": "high",
		"message":  sprintf("`%s` declares tools but its lockfile `%s` is not committed", [cfg.path, cfg.lockfile.path]),
		"file":     cfg.path,
		"lockfile": cfg.lockfile.path,
	}
}

# ISSUE-1002: the config turns lockfiles off.
deny contains finding if {
	_check
	some cfg in _configs
	cfg.lockfileDisabled
	not cfg.lockfileDisabledBy
	finding := {
		"code":     "ISSUE-1002",
		"severity": "high",
		"message":  sprintf("`%s` turns mise lockfiles off with `lockfile = false`", [cfg.path]),
		"file":     cfg.path,
	}
}

# ISSUE-1002 for a config that inherits `lockfile = false` from a parent
# directory's config. The config that sets it gets the finding above; a
# subproject is only reported itself when that config is under
# exemptPaths, so turning lockfiles off from an exempt path still shows.
deny contains finding if {
	_check
	some cfg in _configs
	cfg.lockfileDisabled
	_path_exempt(cfg.lockfileDisabledBy)
	finding := {
		"code":     "ISSUE-1002",
		"severity": "high",
		"message":  sprintf("`%s` inherits `lockfile = false` from `%s`, so mise lockfiles are off", [cfg.path, cfg.lockfileDisabledBy]),
		"file":     cfg.path,
		"setBy":    cfg.lockfileDisabledBy,
	}
}

# ISSUE-1003: a tool request has no matching lock entry. Only judged when
# the lockfile exists: a missing lockfile is ISSUE-1001 alone. A config
# whose lockfile is unknown (its root config is unreadable) is not judged.
deny contains finding if {
	_check
	some cfg in _configs
	not cfg.lockfileDisabled
	not cfg.lockfileUnknown
	cfg.lockfile.present
	some tool in cfg.tools
	not _exempt(tool.name)
	not tool.locked
	finding := {
		"code":     "ISSUE-1003",
		"severity": "high",
		"message":  _not_locked_message(cfg, tool),
		"file":     cfg.path,
		"lockfile": cfg.lockfile.path,
		"package":  tool.name,
		"request":  tool.request,
	}
}

_not_locked_message(cfg, tool) := msg if {
	tool.unreadable
	msg := sprintf("Tool `%s` in `%s` cannot be matched to `%s` because %s", [tool.name, cfg.path, cfg.lockfile.path, tool.unreadable])
} else := msg if {
	cfg.lockfile.version < 1
	msg := sprintf("Tool `%s` in `%s` cannot be matched to `%s`, whose format 0 records no specifiers", [tool.name, cfg.path, cfg.lockfile.path])
} else := sprintf("Tool `%s` = `%s` in `%s` has no entry in `%s`", [tool.name, tool.request, cfg.path, cfg.lockfile.path])

# The configs whose lockfile is judged (ISSUE-1004 to ISSUE-1008): a config that
# turns lockfiles off is ISSUE-1002 alone, and one whose lockfile is
# unknown (its root config is unreadable) is not paired with any.
_locking_configs contains cfg if {
	some cfg in _configs
	not cfg.lockfileDisabled
	not cfg.lockfileUnknown
}

# The locked platforms of the tools a config declares and does not exempt.
_locked_platforms contains [cfg, tool, platform] if {
	some cfg in _locking_configs
	some tool in cfg.tools
	not _exempt(tool.name)
	some platform in tool.locked.platforms
}

# ISSUE-1004: a locked download has no checksum.
deny contains finding if {
	_check.requireChecksums
	some [cfg, tool, platform] in _locked_platforms
	platform.url
	not platform.checksum
	finding := {
		"code":     "ISSUE-1004",
		"severity": "high",
		"message":  sprintf("`%s` locks `%s` %s for `%s` without a checksum", [cfg.lockfile.path, tool.name, tool.locked.version, platform.platform]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
		"platform": platform.platform,
	}
}

# ISSUE-1005: a locked download records a provenance of a kind outside
# trustedProvenance. A platform that records several kinds (a table keyed
# by kind) is read as "kind1,kind2"; each untrusted kind is reported.
deny contains finding if {
	_check
	some [cfg, tool, platform] in _locked_platforms
	platform.provenance
	some kind in split(platform.provenance, ",")
	not kind in _check.trustedProvenance
	finding := {
		"code":       "ISSUE-1005",
		"severity":   "medium",
		"message":    sprintf("`%s` locks `%s` %s for `%s` with provenance `%s`, which is not trusted", [cfg.lockfile.path, tool.name, tool.locked.version, platform.platform, kind]),
		"file":       cfg.lockfile.path,
		"package":    tool.name,
		"platform":   platform.platform,
		"provenance": kind,
	}
}

# ISSUE-1006: a locked download of a backend listed in requireProvenance
# has no provenance.
deny contains finding if {
	some [cfg, tool, platform] in _locked_platforms
	some pattern in _check.requireProvenance
	glob.match(pattern, null, tool.locked.backend)
	platform.url
	not platform.provenance
	finding := {
		"code":     "ISSUE-1006",
		"severity": "medium",
		"message":  sprintf("`%s` locks `%s` %s from `%s` for `%s` without provenance", [cfg.lockfile.path, tool.name, tool.locked.version, tool.locked.backend, platform.platform]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
		"platform": platform.platform,
	}
}

# ISSUE-1007: a tool that locks per-platform downloads misses a platform
# listed in requiredPlatforms. Tools that lock no platform (npm, cargo,
# go, ...) record a version only and are not judged.
deny contains finding if {
	some cfg in _locking_configs
	some tool in cfg.tools
	not _exempt(tool.name)
	count(tool.locked.platforms) > 0
	some required in _check.requiredPlatforms
	not _has_platform(tool.locked, required)
	finding := {
		"code":     "ISSUE-1007",
		"severity": "low",
		"message":  sprintf("`%s` does not lock `%s` %s for `%s`", [cfg.lockfile.path, tool.name, tool.locked.version, required]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
		"platform": required,
	}
}

_has_platform(locked, name) if {
	some p in locked.platforms
	p.platform == name
}

# ISSUE-1008: the lockfile format is older than minimumLockfileVersion.
# One finding per lockfile, however many configs share it.
deny contains finding if {
	minimum := _check.minimumLockfileVersion
	some path, version in _present_lockfiles
	version < minimum
	finding := {
		"code":     "ISSUE-1008",
		"severity": "low",
		"message":  sprintf("`%s` uses lockfile format %d, older than the required format %d", [path, version, minimum]),
		"file":     path,
	}
}

_present_lockfiles[cfg.lockfile.path] := cfg.lockfile.version if {
	some cfg in _locking_configs
	cfg.lockfile.present
}

# ISSUE-1009: a tool declared in asdf's .tool-versions and in no mise
# config of the same directory. mise reads the file but never locks it;
# declaring the tool in mise only fixes that. .tool-versions is read for
# this rule only. Idiomatic version files (.nvmrc, .node-version,
# .python-version, ...), which mise reads only for the tools listed in
# `idiomatic_version_file_enable_tools`, are not read.
deny contains finding if {
	_check
	some entry in input.pipeline.mise.toolVersions
	not _exempt(entry.name)
	not _path_exempt(entry.path)
	finding := {
		"code":     "ISSUE-1009",
		"severity": "medium",
		"message":  sprintf("`%s` declares `%s`, which mise reads but never locks", [entry.path, entry.name]),
		"file":     entry.path,
		"package":  entry.name,
	}
}

# ISSUE-1019: a mise local config is committed. mise loads it on every
# clone, CI included, but a local config is personal and not meant to be
# committed (https://mise.jdx.dev/glossary.html#mise-local-toml), and
# this check judges committed configs only through their lockfile.
deny contains finding if {
	_check
	some p in input.pipeline.mise.localConfigs
	not _path_exempt(p)
	finding := {
		"code":     "ISSUE-1019",
		"severity": "high",
		"message":  sprintf("`%s` is a mise local config committed to the repository, so every clone and CI run loads it", [p]),
		"file":     p,
	}
}

# Backends that download a per-platform binary. Their lock entries record
# one platform table per platform, with the URL and checksum mise verifies.
_binary_backends := {"aqua", "github", "gitlab", "ubi", "http"}

_binary_backend(backend) if {
	prefix := split(backend, ":")[0]
	prefix in _binary_backends
}

# ISSUE-1018: a tool is locked without the download data mise verifies.
# ISSUE-1004 judges a platform that records a URL. A lock entry of a
# binary backend with no platform table at all, or a platform table with
# neither url nor checksum, records nothing to verify a download against.
deny contains finding if {
	_check.requireChecksums
	some cfg in _locking_configs
	some tool in cfg.tools
	not _exempt(tool.name)
	_binary_backend(tool.locked.backend)
	count(object.get(tool.locked, "platforms", [])) == 0
	finding := {
		"code":     "ISSUE-1018",
		"severity": "high",
		"message":  sprintf("`%s` locks `%s` %s from `%s` with no platform, so no download URL or checksum", [cfg.lockfile.path, tool.name, tool.locked.version, tool.locked.backend]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
	}
}

deny contains finding if {
	_check.requireChecksums
	some [cfg, tool, platform] in _locked_platforms
	not platform.url
	not platform.checksum
	finding := {
		"code":     "ISSUE-1018",
		"severity": "high",
		"message":  sprintf("`%s` locks `%s` %s for `%s` with no download URL or checksum", [cfg.lockfile.path, tool.name, tool.locked.version, platform.platform]),
		"file":     cfg.lockfile.path,
		"package":  tool.name,
		"platform": platform.platform,
	}
}
