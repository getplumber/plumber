# METADATA
# title: Forbidden include versions
# description: |
#   Whether a version matches a forbidden_versions pattern. The patterns are
#   globs, read with glob.match as the old CLI read them: {main,master} is
#   main or master.
package gitlab.ci.include.forbidden

# METADATA
# title: Forbidden version
# description: The version matches one of the patterns.
version(v, patterns) if {
	some pattern in patterns
	glob.match(pattern, null, v)
}
