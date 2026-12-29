# METADATA
# title: What the attack paths share
# description: |
#   The letter of a path that anyone can start, and the words of its title.
package lib.attack

# METADATA
# description: The letter of a path that anyone can start. A barrier, or a doubt about one, makes it a D.
grade(barriers) := "E" if {
	barriers == []
} else := "D"

# METADATA
# description: The letter of a path that needs a flaw to be used in a dependency.
vulnerable := "D"

# METADATA
# description: The letter of a path that needs a third party to be compromised first.
exposure := "C"

# METADATA
# description: The names as a list that a person reads, with the first three only when there are more than four.
listed(names) := names[0] if {
	count(names) == 1
} else := $"{concat(", ", array.slice(names, 0, count(names) - 1))} and {names[count(names) - 1]}" if {
	count(names) < 5
} else := $"{concat(", ", array.slice(names, 0, 3))} and {count(names) - 3} other secrets"

# METADATA
# description: The step of a path that a finding gives.
link(from, text) := {"kind": "link", "code": from.code, "file": from.file, "line": from.line, "text": text}

# METADATA
# description: The step of a path that runs the code.
runs(at) := {"kind": "link", "file": at.file, "line": at.line, "text": "their code runs"}

# METADATA
# description: The address names a commit, on a host where a commit can't change.
pinned_url(address) if regex.match(
	concat("", [
		`(?i)^(?:https?://)?(?:raw\.githubusercontent\.com/[^/]+/[^/]+|gist\.githubusercontent\.com/[^/]+/[^/]+/raw|`,
		`github\.com/[^/]+/[^/]+/(?:raw|blob|archive)|[^/]+/.+/-/(?:raw|archive))/[0-9a-f]{40}(?:[/.]|$)`,
	]),
	address,
)
