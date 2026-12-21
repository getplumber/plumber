# METADATA
# title: Jobs must not run Docker-in-Docker
# description: |
#   A job must not use a Docker-in-Docker service: the docker image, from any
#   registry, on a tag that is dind, latest or contains dind. Go gives each
#   service's name and tag in lower case. A docker service with no tag isn't
#   Docker-in-Docker. When detect_insecure_daemon is on, a Docker-in-Docker job
#   must also keep TLS on: DOCKER_TLS_CERTDIR not empty, and DOCKER_HOST not on
#   port 2375, in the job's variables or the root ones. Go gives both
#   variables as the job sets them, then as the root sets them, in any case.
package gitlab.pipeline.docker_in_docker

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
	some job in input.jobs
	service := _dind(job.services)
}

deny contains {
	"code": "ISSUE-413",
	"file": insecure.file,
	"line": insecure.line,
	"job": job.name,
	"message": sprintf("Job `%s` runs Docker-in-Docker with an insecure daemon: %s.", [job.name, insecure.detail]),
} if {
	input.config.detect_insecure_daemon
	some job in input.jobs
	_dind(job.services)
	insecure := _insecure(job)
}

_dind(services) := [s | some s in services; _is_dind(s)][0]

_is_dind(service) if {
	_docker(service.name)
	_dind_tag(service.tag)
}

_docker("docker")

_docker(name) if endswith(name, "/docker")

_dind_tag(tag) if tag in {"dind", "latest"}

_dind_tag(tag) if contains(tag, "dind")

_insecure(job) := object.union(certdir, {"detail": _both(host.value)}) if {
	certdir := _no_certdir(job.tls_certdir)
	host := _plain_host(job.docker_host)
} else := object.union(certdir, {"detail": "the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off"}) if {
	certdir := _no_certdir(job.tls_certdir)
} else := object.union(host, {"detail": $"the `DOCKER_HOST` variable {_port(host.value)}"}) if {
	host := _plain_host(job.docker_host)
}

_both(host) := $"the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` {_port(host)}"

_port(host) := $"uses the non-TLS port 2375 (`{host}`)"

_no_certdir(set) := [v | some v in set; trim_space(v.value) == ""][0]

_plain_host(set) := [v | some v in set; contains(v.value, ":2375")][0]
