# METADATA
# title: Includes must use their latest version
# description: |
#   A component or a project include pinned to a version must use the latest
#   version its project publishes. The analyzer reads the latest one from the
#   CI/CD catalog or the project's tags, without the pre-releases unless there
#   is nothing else, and says whether the include's one is older. A ref that
#   isn't a version number, a forbidden version and a partial version such as 1
#   or 1.2 are left out.
package gitlab.ci.include.outdated

import data.gitlab.ci.include.forbidden

# METADATA
# title: Outdated include
# entrypoint: true
# description: An include uses a version older than the latest one (GL-CI-INCLUDE-2).
deny contains {
	"code": "GL-CI-INCLUDE-2",
	"file": inc.file,
	"line": inc.line,
	"message": $"The include `{inc.source}` uses version `{inc.version}` while the latest is `{inc.latest}`.",
} if {
	some inc in input.includes
	inc.older
	regex.match(`^v?\d+(\.\d+)*([-+].*)?$`, inc.version)
	not forbidden.version(inc.version, input.config.forbidden_versions)
	not _partial(inc.version, inc.latest)
}

_partial(version, latest) if {
	parts := split(trim_prefix(version, "v"), ".")
	latest_parts := split(trim_prefix(latest, "v"), ".")
	count(parts) < count(latest_parts)
	every i, part in parts {
		part == latest_parts[i]
	}
}
