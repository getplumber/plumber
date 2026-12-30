# METADATA
# title: A dependency runs in a job
# description: |
#   A job gives everything it holds to the actions, images and scripts it
#   runs. The input gives each of them that a finding names, once for each
#   job that runs it, with what the job holds. A dependency known to be
#   malicious needs nothing more. One with a known vulnerability needs an
#   attacker who can use it. One that can change needs its owner to be
#   compromised first. Code of the repository's own organization isn't a
#   third party, and GitHub's own isn't either. Nor is an owner that a
#   variable names, since nobody knows who it is. When a finding names an
#   action that downloads code, and another one the download in its source,
#   they make one path, whose first link is the line that uses the action.
package github.attack.dependency

import data.github.workflow.uses.references
import data.lib.attack
import data.lib.attack.github
import data.lib.urls

# METADATA
# title: Paths of a dependency
# entrypoint: true
# description: |
#   For each line that names a dependency with an advisory, or one that can
#   change, the job where it reaches the most.
paths contains {
	"grade": attack.grade(doubts),
	"title": $"{found.source} is known to be malicious and can {github.reach(found.goals)}",
	"whole": github.whole(found.goals),
	"steps": array.flatten([
		attack.take_over(found.link, $"an attacker changed {found.source}: {concat(", ", malicious)}"),
		attack.link(found.link, $"the job `{found.name}` runs it"),
		doubts,
		_ends(found.goals),
	]),
} if {
	some ranked in _advised
	found := _best(ranked)
	malicious := _malicious(found.advisories)
	malicious != []
	doubts := _older(found.link)
}

paths contains {
	"grade": attack.vulnerable,
	"title": $"{found.source} has a known vulnerability and can {github.reach(found.goals)}",
	"whole": github.whole(found.goals),
	"steps": array.flatten([
		{
			"kind": "entry",
			"file": found.link.file,
			"line": found.link.line,
			"text": $"anyone can read how to attack {found.source}: {concat(", ", found.advisories)}",
		},
		attack.link(found.link, $"the job `{found.name}` runs it"),
		_ends(found.goals),
	]),
} if {
	some ranked in _advised
	found := _best(ranked)
	_malicious(found.advisories) == []
}

paths contains {
	"grade": attack.exposure,
	"title": $"If {source} is compromised, it can {github.reach(found.goals)}",
	"whole": github.whole(found.goals),
	"steps": array.flatten([
		attack.take_over(found.link, $"someone takes over {source}"),
		_links(ranked, found.name),
		_links(inside, found.name),
		_ends(found.goals),
	]),
} if {
	some ranked in _exposed
	found := _best(ranked)
	inside := {[rank, i] | some [rank, by] in ranked; _running[by].name == found.name; some i in _inside[by]}
	source := _downloaded(inside, found)
}

_downloaded(inside, found) := $"`{found.link.refs[1]}`" if {
	count(found.link.refs) == 2
	inside != set()
} else := found.source

_running := [object.union(job, {"goals": goals, "source": _named(job.check, ref)}) |
	some job in input.jobs
	some ref in _dependencies(job)
	not job.never
	not github.disabled(job.state)
	goals := github.goals(job)
	goals != []
]

_advised[[job.link.file, job.link.line, job.source]] contains [github.rank(job.goals), i] if {
	some i, job in _running
	job.check == "known_cves"
}

_exposed[[job.link.file, job.link.line, job.source]] contains [github.rank(job.goals), i] if {
	some i, job in _running
	job.check != "known_cves"
	not _installed(job)
	not i in _merged
}

_merged contains i if {
	some downloads in _inside
	some i in downloads
}

_inside[by] contains i if {
	some by, action in _running
	action.check == "mutable_remote_code"
	not _installed(action)
	some address in array.slice(action.link.refs, 1, count(action.link.refs))
	some i in _downloads[[action.name, $"`{address}`"]]
	_running[i].goals == action.goals
	_running[i].missing in {"", action.missing}
	contains(lower(_running[i].link.file), _source(action.link.refs[0]))
}

_downloads[[job.name, job.source]] contains i if {
	some i, job in _running
	job.check == "unverified_scripts"
}

_source(uses) := $"/{owner}/{name}/blob/{lower(split(uses, "@")[1])}/" if {
	[owner, name] := array.slice(split(data.lib.github.action(uses), "/"), 0, 2)
}

_links(ranked, name) := sort({step |
	some [_, i] in ranked
	job := _running[i]
	job.name == name
	step := attack.link(job.link, $"the job `{name}` {_runs(job)}")
})

_named("mutable_remote_code", ref) := $"what `{ref}` downloads"

_named(check, ref) := $"`{ref}`" if check != "mutable_remote_code"

_best(ranked) := _running[min(ranked)[1]]

_ends(goals) := [goal.step | some goal in goals]

_runs(job) := $"runs {job.source}, which its owner can change" if job.check in {"pinned_by_sha", "forbidden_tags"}

_runs(job) := "runs what it downloads, without checking it" if job.check == "unverified_scripts"

_runs(job) := $"runs {job.source}, without checking it" if job.check == "mutable_remote_code"

_dependencies(job) := job.link.refs if job.check == "known_cves"

_dependencies(job) := [job.link.refs[0]] if {
	job.check == "mutable_remote_code"
	_foreign_download(job.link.refs[0], array.slice(job.link.refs, 1, count(job.link.refs)))
}

_dependencies(job) := [ref | some ref in job.link.refs; not _own_name(ref)] if job.check == "pinned_by_sha"

_dependencies(job) := [ref |
	some ref in job.link.refs
	not _own_address(ref)
	not urls.names_a_commit(ref)
] if {
	job.check in {"forbidden_tags", "unverified_scripts"}
}

_foreign_download(name, []) if not _own_name(name)

_foreign_download(_, addresses) if {
	some address in addresses
	not _own_address(address)
}

_own_name(name) if _own_owner(split(lower(name), "/")[0])

_own_address(address) if {
	regex.match(_on_github, address)
	_own_name(regex.replace(address, _on_github, ""))
}

_own_address(address) if {
	input.owner != ""
	regex.match($`(?i)^(?:https?://)?{input.owner}\.github\.io(?:/|$)`, address)
}

_on_github := concat("", [
	`(?i)^(?:https?://)?`,
	`(?:(?:raw|gist)\.githubusercontent\.com|(?:codeload\.)?github\.com|api\.github\.com/repos|ghcr\.io)/`,
])

_own_owner(owner) if owner == input.owner

_own_owner(owner) if references.official(owner)

_own_owner(owner) if contains(owner, "$")

_malicious(ids) := [id | some id in ids; "CWE-506" in object.get(input.categories, id, [])]

_older(at) := [github.barrier(at.file, at.line, text)] if {
	regex.match(`@[0-9a-fA-F]{40}$`, at.refs[0])
	text := "the job pins a commit, which may be older than the attack"
} else := []

_installed(job) if {
	job.missing in _on_every_runner
	not job.container
	job.runners != []
	every label in job.runners {
		regex.match(`^(ubuntu|windows|macos)-(latest|[0-9.]+)(-(arm|intel|large|xlarge))?$`, label)
	}
}

_on_every_runner := {"rustup", "gh", "jq", "yq"}
