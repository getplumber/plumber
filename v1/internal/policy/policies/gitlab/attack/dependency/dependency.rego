# METADATA
# title: A dependency runs in a pipeline
# description: |
#   A job gives the secrets it gets to its image and to the scripts it
#   downloads. An included file can add jobs, so it reaches every secret of
#   the pipeline. The input gives each of them that a finding says can
#   change, with the rules of the job and of the pipeline, and the CI/CD
#   variables of the settings. Code of the project's own top-level group
#   isn't a third party, and GitLab's own isn't either.
package gitlab.attack.dependency

import data.lib.attack
import data.lib.attack.gitlab
import data.lib.urls

# METADATA
# title: Paths of a dependency
# entrypoint: true
# description: For each line that names a dependency that can change, the job where it reaches the most.
paths contains {
	"grade": attack.exposure,
	"title": $"If `{source}` is compromised, it can use {attack.listed(secrets)}",
	"steps": array.flatten([
		attack.take_over({"file": file, "line": line}, $"someone takes over `{source}`"),
		sort({attack.link(user.link, user.runs) | some user in users; user.name == name}),
		[gitlab.goal(secret) | some secret in secrets],
	]),
} if {
	some [file, line, source], users in _users
	[_, name, secrets] := min({[0 - count(user.secrets), user.name, user.secrets] | some user in users})
}

_users[[job.link.file, job.link.line, source]] contains {
	"name": job.name, "secrets": secrets,
	"link": job.link, "runs": _runs(job, source),
} if {
	some job in input.jobs
	secrets := sort({v.name | some v in gitlab.gets(job, input.workflow, input.variables)})
	secrets != []
	some source in _third_parties(job.link.refs)
}

_users[[link.file, link.line, source]] contains {
	"name": "", "secrets": _every_secret,
	"link": link, "runs": $"every pipeline includes `{source}`, which its owner can change",
} if {
	_every_secret != []
	some link in input.includes
	some source in _third_parties(link.refs)
}

default _every_secret := []

_every_secret := sort({v.name | some v in input.variables; gitlab.secret(v)}) if {
	gitlab.pipeline_outside(input.workflow)
} else := sort({v.name | some v in input.variables; gitlab.secret(v); not v.protected}) if {
	gitlab.pipeline_starts(input.workflow)
}

_runs(job, source) := $"the job `{job.name}` runs `{source}`, which its owner can change" if {
	job.check == "forbidden_tags"
} else := $"the job `{job.name}` runs what it downloads, without checking it"

_third_parties(refs) := [ref |
	some ref in refs
	place := regex.replace(lower(ref), `^(?:https?://)?([^/:]+)(?::(?:80|443))?/`, "$1/")
	not _own(place)
	not urls.names_a_commit(ref)
]

_own(ref) if {
	not _elsewhere(ref)
	some prefix in _not_third_parties
	startswith(ref, prefix)
}

_own(ref) if {
	some rest in _on_the_instance(ref)
	regex.match(`^(?:[^/]*\$|api/v4/projects/(?:\d+|[^/]*\$[^/]*)/)`, rest)
}

_elsewhere(ref) if regex.match(`(^|/)\.\.(/|$)|/dependency_proxy/containers/`, ref)

_on_the_instance(ref) := {trim_prefix(ref, $"{host}/") |
	some host in {input.host, input.registry}
	host != ""
	startswith(ref, $"{host}/")
}

_not_third_parties := ({$"{host}/{path}" |
	input.group != ""
	some host in {input.host, input.registry}
	host != ""
	some path in {$"{input.group}/", $"api/v4/projects/{input.group}%2f"}
} | data.lib.gitlab.official_components) | {"registry.gitlab.com/gitlab-org/", "registry.gitlab.com/security-products/"}
