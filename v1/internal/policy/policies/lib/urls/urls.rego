# METADATA
# title: Addresses
# description: Whether an address names a commit, so its content can't change.
package lib.urls

# METADATA
# description: The address names a commit, on a host where a commit can't change.
names_a_commit(address) if regex.match(
	concat("", [
		`(?i)^(?:https?://)?(?:raw\.githubusercontent\.com/[^/]+/[^/]+|gist\.githubusercontent\.com/[^/]+/[^/]+/raw|`,
		`github\.com/[^/]+/[^/]+/(?:raw|blob|archive)|[^/]+/.+/-/(?:raw|archive))/[0-9a-f]{40}(?:[/.]|$)`,
	]),
	address,
)
