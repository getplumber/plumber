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
#   variable names, since nobody knows who it is.
package github.attack.dependency

import data.github.workflow.uses.references
import data.lib.attack
import data.lib.attack.github

# METADATA
# title: Paths of a dependency
# entrypoint: true
# description: |
#   For each line that names a dependency with an advisory, or one that can
#   change, the job where it reaches the most.
paths contains {
	"grade": attack.grade(doubts),
	"title": $"{found.source} is known to be malicious and can {github.reach(found.goals)}",
	"steps": array.flatten([
		_entry(found.link, $"an attacker changed {found.source}: {concat(", ", malicious)}"),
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
	"steps": array.flatten([
		_entry(found.link, $"anyone can read how to attack {found.source}: {concat(", ", found.advisories)}"),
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
	"title": $"If {found.source} is compromised, it can {github.reach(found.goals)}",
	"steps": array.flatten([
		_entry(found.link, $"someone takes over {found.source}"),
		_links(ranked, found.name),
		_ends(found.goals),
	]),
} if {
	some ranked in _exposed
	found := _best(ranked)
}

_running := [object.union(job, {"goals": goals, "source": _named(job.check, ref)}) |
	some job in input.jobs
	some ref in _dependencies(job)
	not job.never
	not github.disabled(job.state)
	goals := github.goals(job)
	goals != []
]

_advised[[job.link.file, job.link.line, job.source]] contains [_rank(job.goals), i] if {
	some i, job in _running
	job.check == "known_cves"
}

_exposed[[job.link.file, job.link.line, job.source]] contains [_rank(job.goals), i] if {
	some i, job in _running
	job.check != "known_cves"
	not _installed(job)
}

_rank(goals) := [0 - count(every_secret), 0 - count(goals)] if {
	every_secret := [goal | some goal in goals; goal.name == "every secret of the repository"]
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

_entry(at, text) := {"kind": "entry", "file": at.file, "line": at.line, "text": text}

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
	not attack.pinned_url(ref)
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
