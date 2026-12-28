# METADATA
# title: No lockfile may have a format older than the minimum
# description: |
#   Older formats record less. Only the lockfiles that a config uses are judged.
package mise.lockfile.format

import data.mise.exempt
import data.mise.pairing

# METADATA
# title: Lockfile format too old
# entrypoint: true
# description: The lockfile format is older than the minimum (ISSUE-1008).
deny contains {
	"code": "ISSUE-1008",
	"file": config.lockfile.path,
	"line": lockfile.line,
	"message": $"The lockfile has format {lockfile.version}, older than the required format {minimum}.",
} if {
	minimum := input.config.minimum_version
	some config in input.configs
	pairing.judged(config)
	not exempt.path(input.config.exempt_paths, config.path)
	lockfile := input.lockfiles[config.lockfile.path]
	lockfile.version < minimum
}
