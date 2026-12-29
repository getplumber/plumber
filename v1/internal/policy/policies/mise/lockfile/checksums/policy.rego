# METADATA
# title: Every locked download must have a checksum
# description: |
#   Without one, mise can't verify that the bytes it downloads are the ones that
#   were locked.
package mise.lockfile.checksums

import data.mise.installs
import data.mise.lockfile.entries

# METADATA
# title: Checksum missing
# entrypoint: true
# description: A locked download has no checksum (MISE-LOCKFILE-5).
deny contains {
	"code": "MISE-LOCKFILE-5",
	"file": path,
	"line": platform.line,
	"message": $"{entries.named(entry)} is locked for `{platform.name}` without a checksum.",
	"installs": installs.locked(entry, entries.projects(path, entry), [platform.name]),
} if {
	some [path, entry] in entries.locked
	some platform in entry.platforms
	platform.url != ""
	platform.checksum == ""
}

# METADATA
# title: Nothing to verify
# description: |
#   A backend that downloads binaries has an entry with no platform, or with a
#   platform that has neither URL nor checksum (MISE-LOCKFILE-6).
deny contains {
	"code": "MISE-LOCKFILE-6",
	"file": path,
	"line": entry.line,
	"message": concat("", [
		$"{entries.named(entry)} is locked from `{entry.backend}` ",
		"with no platform, so no download URL or checksum.",
	]),
	"installs": installs.locked(entry, entries.projects(path, entry), []),
} if {
	some [path, entry] in entries.locked
	entry.platforms == []
	split(entry.backend, ":")[0] in {"aqua", "github", "gitlab", "ubi", "http"}
}

deny contains {
	"code": "MISE-LOCKFILE-6",
	"file": path,
	"line": platform.line,
	"message": $"{entries.named(entry)} is locked for `{platform.name}` with no download URL or checksum.",
	"installs": installs.locked(entry, entries.projects(path, entry), [platform.name]),
} if {
	some [path, entry] in entries.locked
	some platform in entry.platforms
	platform.url == ""
	platform.checksum == ""
}
