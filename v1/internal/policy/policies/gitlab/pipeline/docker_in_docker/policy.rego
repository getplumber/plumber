# METADATA
# title: Jobs must not run Docker-in-Docker
# description: |
#   A job must not use a Docker-in-Docker service: the docker image, from any
#   registry, on a tag that is dind, latest or contains dind. A docker service
#   with no tag isn't Docker-in-Docker. When detect_insecure_daemon is on, a
#   Docker-in-Docker job must also keep TLS on: DOCKER_TLS_CERTDIR not empty,
#   and DOCKER_HOST not on port 2375.
package gitlab.pipeline.docker_in_docker

import data.lib.images

# METADATA
# title: Docker-in-Docker
# entrypoint: true
# description: A job uses a Docker-in-Docker service (ISSUE-412), with TLS off (ISSUE-413).
deny contains {
	"code": "ISSUE-412",
	"file": service.file,
	"line": service.line,
	"job": job.name,
	"message": sprintf("Job `%s` uses the Docker-in-Docker service `%s`.", [job.name, service.ref]),
} if {
	some job in input.ci.jobs
	service := _dind(job)
}

deny contains {
	"code": "ISSUE-413",
	"file": insecure.file,
	"line": insecure.line,
	"job": job.name,
	"message": sprintf("Job `%s` runs Docker-in-Docker with an insecure daemon: %s.", [job.name, insecure.detail]),
} if {
	input.config.detect_insecure_daemon
	some job in input.ci.jobs
	_dind(job)
	insecure := _insecure(job)
}

_dind(job) := [s | some s in object.get(job, "services", []); _is_dind(s.ref)][0]

_is_dind(ref) if {
	image := images.parse(lower(ref))
	_docker(image.name)
	endswith(lower(ref), concat(":", ["", image.tag]))
	_dind_tag(image.tag)
}

_docker("docker")

_docker(name) if endswith(name, "/docker")

_dind_tag(tag) if tag in {"dind", "latest"}

_dind_tag(tag) if contains(tag, "dind")

_variable(job, name) := v if {
	some n, v in object.get(job, "variables", {})
	upper(n) == name
} else := v if {
	some n, v in object.get(input.ci, "variables", {})
	upper(n) == name
}

_insecure(job) := object.union(certdir, {"detail": _both(host.value)}) if {
	certdir := _no_certdir(job)
	host := _plain_host(job)
} else := object.union(certdir, {"detail": "the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off"}) if {
	certdir := _no_certdir(job)
} else := object.union(host, {"detail": $"the `DOCKER_HOST` variable {_port(host.value)}"}) if {
	host := _plain_host(job)
}

_both(host) := $"the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` {_port(host)}"

_port(host) := $"uses the non-TLS port 2375 (`{host}`)"

_no_certdir(job) := v if {
	v := _variable(job, "DOCKER_TLS_CERTDIR")
	trim_space(v.value) == ""
}

_plain_host(job) := v if {
	v := _variable(job, "DOCKER_HOST")
	contains(v.value, ":2375")
}
