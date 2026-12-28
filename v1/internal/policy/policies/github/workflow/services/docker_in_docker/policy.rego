# METADATA
# title: Jobs must not run Docker-in-Docker
# description: |
#   A job must not have a Docker-in-Docker service. When detect_insecure_daemon
#   is on, a Docker-in-Docker job must also keep TLS on: DOCKER_TLS_CERTDIR not
#   empty in the env of the service, the only one the daemon gets, and
#   DOCKER_HOST not on port 2375 in the env of the container, a step, the job or
#   the workflow, where the client reads it.
package github.workflow.services.docker_in_docker

import data.lib.docker_in_docker

# METADATA
# title: Docker-in-Docker
# entrypoint: true
# description: A job has a Docker-in-Docker service (GH-WORKFLOW-SERVICES-1), with TLS off (GH-WORKFLOW-SERVICES-2).
deny contains {
	"code": "GH-WORKFLOW-SERVICES-1",
	"file": job.file,
	"line": service.line,
	"job": job.name,
	"message": $"Job `{job.name}` uses the Docker-in-Docker service `{service.ref}`.",
} if {
	some job in input.jobs
	service := docker_in_docker.service(job.services)
}

deny contains {
	"code": "GH-WORKFLOW-SERVICES-2",
	"file": job.file,
	"line": insecure.line,
	"job": job.name,
	"message": $"Job `{job.name}` runs Docker-in-Docker with an insecure daemon: {insecure.detail}.",
} if {
	input.config.detect_insecure_daemon
	some job in input.jobs
	service := docker_in_docker.service(job.services)
	insecure := docker_in_docker.insecure({"tls_certdir": service.tls_certdir, "docker_host": job.docker_host})
}
