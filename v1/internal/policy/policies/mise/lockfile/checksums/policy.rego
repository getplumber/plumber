# METADATA
# title: Every locked download must have a checksum
# description: |
#   Without one, mise can't verify that the bytes it downloads are the ones that
#   were locked.
package mise.lockfile.checksums

import data.mise.lockfile.entries

# METADATA
# title: Checksum missing
# entrypoint: true
# description: A locked download has no checksum (ISSUE-1004).
deny contains {
	"code": "ISSUE-1004",
	"file": path,
	"line": platform.line,
	"message": $"{entries.named(entry)} is locked for `{platform.name}` without a checksum.",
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
#   platform that has neither URL nor checksum (ISSUE-1018).
deny contains {
	"code": "ISSUE-1018",
	"file": path,
	"line": entry.line,
	"message": concat("", [
		$"{entries.named(entry)} is locked from `{entry.backend}` ",
		"with no platform, so no download URL or checksum.",
	]),
} if {
	some [path, entry] in entries.locked
	entry.platforms == []
	split(entry.backend, ":")[0] in {"aqua", "github", "gitlab", "ubi", "http"}
}

deny contains {
	"code": "ISSUE-1018",
	"file": path,
	"line": platform.line,
	"message": $"{entries.named(entry)} is locked for `{platform.name}` with no download URL or checksum.",
} if {
	some [path, entry] in entries.locked
	some platform in entry.platforms
	platform.url == ""
	platform.checksum == ""
}
