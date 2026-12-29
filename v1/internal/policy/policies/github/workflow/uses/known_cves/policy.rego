# METADATA
# title: Actions must have no known vulnerability
# description: |
#   The version of an action must be outside the ranges that GitHub's security
#   advisories give for it. The input gives the lowest and the highest version
#   each reference can name: a moving tag such as v4 covers every 4.x, and
#   counts only when all of them are affected. A reference with no version,
#   such as a branch or a commit without a tag, is left out. A range that
#   can't be read affects every version. A pre-release, or a tag with a suffix
#   such as v3-node20, is compared only with a pre-release of the same version.
#   A withdrawn advisory is left out.
package github.workflow.uses.known_cves

import data.github.workflow.uses.references

# METADATA
# title: Vulnerable action
# entrypoint: true
# description: A step or a call uses a version with a published advisory (GH-WORKFLOW-USES-5).
deny contains {
	"code": "GH-WORKFLOW-USES-5",
	"file": ref.file,
	"line": ref.line,
	"job": ref.job,
	"refs": [ref.uses],
	"advisories": ids,
	"message": $"{references.subject(ref)}, which has published security advisories: {concat(", ", links)}.",
} if {
	some ref in input.references
	versions := input.versions[ref.revision]
	ids := sort({advisory.id |
		some advisory in input.advisories[ref.repository]
		not advisory.withdrawn
		_affects(advisory, versions)
	})
	ids != []
	links := [$"{id} (https://github.com/advisories/{id})" | some id in ids]
}

_affects(advisory, _) if not advisory.readable

_affects(advisory, versions) if {
	every bound in advisory.affected {
		_comparable(versions.low, bound.version)
		_within(versions.low, bound)
		_within(versions.high, bound)
	}
}

_comparable(version, _) if version[4] == 1

_comparable(version, limit) if {
	limit[4] == 0
	array.slice(version, 0, 4) == array.slice(limit, 0, 4)
}

_within(version, bound) if {
	bound.operator == "<"
	version < bound.version
}

_within(version, bound) if {
	bound.operator == "<="
	version <= bound.version
}

_within(version, bound) if {
	bound.operator == ">"
	version > bound.version
}

_within(version, bound) if {
	bound.operator == ">="
	version >= bound.version
}

_within(version, bound) if {
	bound.operator == "="
	version == bound.version
}
