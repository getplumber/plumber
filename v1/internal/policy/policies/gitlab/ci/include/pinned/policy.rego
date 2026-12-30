# METADATA
# title: Includes must be pinned
# description: |
#   An included file can add jobs to the pipeline, so its owner must not be
#   able to change it later. A remote file needs an integrity hash, unless its
#   URL names a commit. A component or a file of another project needs a full
#   commit SHA. The project itself, its top-level group with trust_same_group,
#   and the globs of trusted_sources are left out. So is a version that
#   forbidden_versions reports, and one that only a variable names.
package gitlab.ci.include.pinned

import data.gitlab.ci.include.forbidden
import data.lib.attack

# METADATA
# title: Include that can change
# entrypoint: true
# description: |
#   A remote file is included without a hash of its content (GL-CI-INCLUDE-9),
#   or a component or a file of another project is included by a name that can
#   move (GL-CI-INCLUDE-10).
deny contains {
	"code": "GL-CI-INCLUDE-9",
	"file": inc.file,
	"line": inc.line,
	"refs": [inc.source],
	"message": $"The remote include `{inc.source}` has no `integrity`, so whoever controls it can change it.",
} if {
	some inc in _untrusted
	inc.kind == "remote"
	inc.integrity == ""
	not _names_a_commit(inc)
}

deny contains {
	"code": "GL-CI-INCLUDE-10",
	"file": inc.file,
	"line": inc.line,
	"refs": [inc.address],
	"message": $"The include {_named(inc)} {_moving(inc.ref)}. Pin it to a full commit SHA.",
} if {
	some inc in _untrusted
	inc.kind != "remote"
	not contains(inc.ref, "$")
	not regex.match(`^[0-9a-fA-F]{40}$`, inc.ref)
	not forbidden.version(inc.version, input.config.forbidden_versions)
}

_names_a_commit(inc) if {
	not inc.dot_segment
	attack.pinned_url(inc.source)
}

_named(inc) := $"`{inc.source}` of `{inc.address}`" if {
	inc.kind == "project"
} else := $"`{inc.source}`"

_moving("") := "names no version, so it follows the default branch"

_moving(ref) := $"uses `{ref}`, which its owner can move" if ref != ""

_untrusted contains inc if {
	some inc in input.includes
	not _trusted(inc)
}

_trusted(inc) if {
	not inc.dot_segment
	some prefix in _own
	startswith($"{inc.address}/", prefix)
}

_trusted(inc) if {
	not inc.dot_segment
	some pattern in input.config.trusted_sources
	glob.match(pattern, null, inc.address)
}

_own contains $"{input.host}/{input.project}/" if input.project != ""

_own contains $"{input.host}/{input.group}/" if {
	input.config.trust_same_group
	input.group != ""
}
