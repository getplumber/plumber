# METADATA
# title: A checkout must not keep its credentials
# description: |
#   actions/checkout keeps the job's token on the runner unless
#   persist-credentials is off. The input gives each checkout with the
#   uploads that run after it in the same job, those of composite actions
#   included. Paths are relative to the workspace, and the workspace itself is
#   an empty path. A persist-credentials that is an expression counts as on,
#   since its value isn't known. Since version 6, the token is in a file
#   outside .git, so an upload doesn't take it.
package github.workflow.secrets.persisted_credentials

# METADATA
# title: Persisted credentials
# entrypoint: true
# description: |
#   A checkout keeps its credentials, and a later step uploads them
#   (GH-WORKFLOW-SECRETS-4) or none does (GH-WORKFLOW-SECRETS-2).
deny contains {
	"code": "GH-WORKFLOW-SECRETS-4",
	"file": place.file,
	"line": place.line,
	"job": place.job,
	"message": concat("", [
		$"`{place.uses}` keeps the job's token in `.git`, and `{found.uses}` at {found.file}:{found.line} ",
		$"uploads it with the path `{found.path}`, so whoever downloads the artifact can read the token.",
	]),
} if {
	# OPA evaluates a whole rule once, but a rule looked up by key once per key.
	# regal ignore:pointless-reassignment
	leaks := _leaks
	some place in _places
	found := min(leaks[[place.file, place.line, place.job]])
}

deny contains {
	"code": "GH-WORKFLOW-SECRETS-2",
	"file": place.file,
	"line": place.line,
	"job": place.job,
	"message": concat("", [
		$"`{place.uses}` keeps the job's token on the runner, where every later step can read it. ",
		"Set `persist-credentials: false`.",
	]),
} if {
	# OPA evaluates a whole rule once, but a rule looked up by key once per key.
	# regal ignore:pointless-reassignment
	leaks := _leaks
	some place in _places
	not leaks[[place.file, place.line, place.job]]
}

_places contains {"file": c.file, "line": c.line, "job": c.job, "uses": c.uses} if some c in _persisting

_persisting contains c if {
	some c in input.checkouts
	_kept(c.persist_credentials)
	not regex.match(`^v1(\.[0-9]+){0,2}$`, c.ref)
}

_kept(value) if upper(value) == "TRUE"

_kept(value) if contains(value, "${{")

_leaks[[c.file, c.line, c.job]] contains leak if {
	# OPA evaluates a whole rule once, but a rule looked up by key once per key.
	# regal ignore:pointless-reassignment
	packing := _packing
	some c in _persisting
	not _outside_git(c.ref)
	some i in c.later
	some leak in packing[[c.directory, i]]
}

_outside_git(ref) if regex.match(`^v([6-9]|[1-9][0-9]+)(\.|$)`, ref)

_packing[[directory, i]] contains {"file": u.file, "line": u.line, "uses": u.uses, "path": path} if {
	some directory in _directories
	some i, u in _uploads
	taking := {n | some n, p in u.patterns; not p.exclude; _takes_git(p.path, directory)}
	last := max(taking)
	dropping := {n | some n, p in u.patterns; n > last; p.exclude; _drops_git(p.path, directory)}
	dropping == set()
	path := min({u.patterns[n].text | some n in taking})
}

_directories contains c.directory if some c in _persisting

_uploads[i] := u if {
	some i, u in input.uploads
	_with_hidden_files(u)
}

_with_hidden_files(u) if lower(u.hidden_files) == "true"

_with_hidden_files(u) if regex.match(`^v([12]|3\.[01]|4\.[0-3])(\.|$)`, u.ref)

_takes_git(".*", _)

_takes_git(path, directory) if _covers(path, directory)

_takes_git(path, _) if regex.match(`(^|/)\.git(/|$)`, path)

_drops_git(path, directory) if _covers(path, directory)

_drops_git(path, _) if regex.match(`^\*\*/\.git(/(\*\*?|config))?$`, path)

_drops_git(path, directory) if {
	git := trim_prefix($"{directory}/.git", "/")
	path in {git, $"{git}/*", $"{git}/**", $"{git}/config"}
}

_covers(path, _) if path in {"", "**", "**/*", "*", "*/**"}

_covers(path, directory) if path == trim_prefix($"{directory}/.*", "/")

_covers(path, directory) if {
	root := regex.replace(path, `(/\*\*/\*|/\*\*|/\*)$`, "")
	startswith($"{directory}/", $"{root}/")
}
