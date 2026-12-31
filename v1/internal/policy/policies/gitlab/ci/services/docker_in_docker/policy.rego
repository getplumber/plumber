# METADATA
# title: Jobs must not run Docker-in-Docker
# description: |
#   A job must not use a Docker-in-Docker service: the docker image, from any
#   registry, on a tag that is dind, latest or contains dind. Go gives each
#   service's name and tag in lower case. A docker service with no tag isn't
#   Docker-in-Docker. When detect_insecure_daemon is on, a Docker-in-Docker job
#   must also keep TLS on: DOCKER_TLS_CERTDIR not empty, and DOCKER_HOST not on
#   port 2375, in the job's variables or the root ones. Go gives both
#   variables as each job sets them and, once, as the root sets them, in any
#   case. The job's come first, and a job that doesn't inherit one of the root's
#   leaves it out.
package gitlab.ci.services.docker_in_docker

import data.lib.docker_in_docker

# METADATA
# title: Docker-in-Docker
# entrypoint: true
# description: A job uses a Docker-in-Docker service (GL-CI-SERVICES-1), with TLS off (GL-CI-SERVICES-2).
deny contains {
	"code": "GL-CI-SERVICES-1",
	"file": service.file,
	"line": service.line,
	"job": job.name,
	"message": sprintf("Job `%s` uses the Docker-in-Docker service `%s`.", [job.name, service.ref]),
} if {
	some job in input.jobs
	service := docker_in_docker.service(job.services)
}

deny contains {
	"code": "GL-CI-SERVICES-2",
	"file": insecure.file,
	"line": insecure.line,
	"job": job.name,
	"message": sprintf("Job `%s` runs Docker-in-Docker with an insecure daemon: %s.", [job.name, insecure.detail]),
} if {
	input.config.detect_insecure_daemon
	some job in input.jobs
	docker_in_docker.service(job.services)
	insecure := docker_in_docker.insecure({
		"tls_certdir": array.concat(job.tls_certdir, _inherited(job.inherits, "tls_certdir")),
		"docker_host": array.concat(job.docker_host, _inherited(job.inherits, "docker_host")),
	})
}

_inherited(inherits, variable) := _root[variable] if inherits[variable]

else := []

_root := docker_in_docker.unsafe(input.root)
