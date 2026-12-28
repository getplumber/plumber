# METADATA
# title: Every recorded provenance must be trusted
# description: |
#   A locked download may record who built it. The kinds it records must be
#   trusted, and the backends of required must record one.
package mise.lockfile.provenance

import data.mise.lockfile.entries

# METADATA
# title: Provenance not trusted
# entrypoint: true
# description: A locked download records a provenance that isn't trusted (MISE-LOCKFILE-7).
deny contains {
	"code": "MISE-LOCKFILE-7",
	"file": path,
	"line": platform.line,
	"message": concat("", [
		$"{entries.named(entry)} is locked for `{platform.name}` ",
		$"with an untrusted provenance: {entries.names(untrusted)}.",
	]),
} if {
	some [path, entry] in entries.locked
	some platform in entry.platforms
	untrusted := [kind | some kind in platform.provenance; not kind in input.config.trusted]
	untrusted != []
}

# METADATA
# title: Provenance missing
# description: A download of a backend that must record its provenance has none (MISE-LOCKFILE-8).
deny contains {
	"code": "MISE-LOCKFILE-8",
	"file": path,
	"line": platform.line,
	"message": $"{entries.named(entry)} is locked for `{platform.name}` from `{entry.backend}` without provenance.",
} if {
	some [path, entry] in entries.locked
	some pattern in input.config.required
	glob.match(pattern, null, entry.backend)
	some platform in entry.platforms
	platform.url != ""
	platform.provenance == []
}
