# METADATA
# title: Docker-in-Docker
# description: |
#   The decisions both forges share about Docker-in-Docker services. Go gives
#   each service's name and tag in lower case.
package lib.docker_in_docker

# METADATA
# title: Docker-in-Docker service
# description: |
#   The first Docker-in-Docker service: the docker image, from any registry, on
#   a tag that is dind, latest or contains dind.
service(services) := [s | some s in services; _is_dind(s)][0]

_is_dind(service) if {
	_docker(service.name)
	_dind_tag(service.tag)
}

_docker("docker")

_docker(name) if endswith(name, "/docker")

_dind_tag(tag) if tag in {"dind", "latest"}

_dind_tag(tag) if contains(tag, "dind")

# METADATA
# title: Insecure daemon
# description: |
#   The variable that leaves the daemon without TLS, with what it does as
#   detail: an empty DOCKER_TLS_CERTDIR first, then a DOCKER_HOST on port 2375.
insecure(job) := object.union(certdir, {"detail": _both(host.value)}) if {
	certdir := _no_certdir(job.tls_certdir)
	host := _plain_host(job.docker_host)
} else := object.union(certdir, {"detail": "the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off"}) if {
	certdir := _no_certdir(job.tls_certdir)
} else := object.union(host, {"detail": $"the `DOCKER_HOST` variable {_port(host.value)}"}) if {
	host := _plain_host(job.docker_host)
}

# METADATA
# title: Variables that turn TLS off
# description: |
#   The first empty DOCKER_TLS_CERTDIR and the first DOCKER_HOST on port 2375 of
#   a scope that many jobs share, so each job reads two values at most.
unsafe(scope) := {
	"tls_certdir": [v | v := _no_certdir(scope.tls_certdir)],
	"docker_host": [v | v := _plain_host(scope.docker_host)],
}

_both(host) := $"the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` {_port(host)}"

_port(host) := $"uses the non-TLS port 2375 (`{host}`)"

_no_certdir(set) := [v | some v in set; trim_space(v.value) == ""][0]

_plain_host(set) := [v | some v in set; contains(v.value, ":2375")][0]
