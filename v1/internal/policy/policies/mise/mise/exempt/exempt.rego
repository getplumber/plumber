# METADATA
# title: Exemptions
# description: What the settings leave out of every mise check.
package mise.mise.exempt

# METADATA
# title: Exempted path
# description: |
#   True when a pattern of mise.exempt_paths covers the path. A star stays in
#   one folder, and two cross folders.
path(patterns, name) if {
	some pattern in patterns
	glob.match(pattern, ["/"], name)
}
