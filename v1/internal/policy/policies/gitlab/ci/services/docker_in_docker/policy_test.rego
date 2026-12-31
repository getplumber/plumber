package gitlab.ci.services.docker_in_docker_test

import data.gitlab.ci.services.docker_in_docker as policy

service(ref, name, tag) := {"ref": ref, "file": ".gitlab-ci.yml", "line": 6, "name": name, "tag": tag}

dind := service("docker:dind", "docker", "dind")

mirror := service("registry.example.com/mirror/Docker:latest", "registry.example.com/mirror/docker", "latest")

variable(value) := {"name": "V", "value": value, "job": "build", "file": "ci/a.yml", "line": 4}

job(services, certdir, host) := {
	"name": "build", "services": services, "tls_certdir": certdir, "docker_host": host,
	"inherits": {"tls_certdir": true, "docker_host": true},
}

refusing(job, variable) := object.union(job, {"inherits": {variable: false}})

root(certdir, host) := {"tls_certdir": certdir, "docker_host": host}

no_root := root([], [])

uses(ref) := $"Job `build` uses the Docker-in-Docker service `{ref}`."

insecure(detail) := $"Job `build` runs Docker-in-Docker with an insecure daemon: {detail}."

plain(host) := $"uses the non-TLS port 2375 (`{host}`)"

cases := {
	"docker:dind": {"job": job([dind], [], []), "want": {uses("docker:dind")}},
	"a dind tag, after another service": {
		"job": job([service("redis:7", "redis", "7"), service("docker:24-dind", "docker", "24-dind")], [], []),
		"want": {uses("docker:24-dind")},
	},
	"latest from another registry": {
		"job": job([mirror], [], []),
		"want": {uses("registry.example.com/mirror/Docker:latest")},
	},
	"only the first dind service": {
		"job": job([service("docker:24-dind", "docker", "24-dind"), dind], [], []),
		"want": {uses("docker:24-dind")},
	},
	"not Docker-in-Docker": {
		"job": job(
			[
				service("docker", "docker", ""),
				service("docker:24", "docker", "24"),
				service("mydocker:dind", "mydocker", "dind"),
				service("docker@sha256:abc", "docker", ""),
			],
			[variable("")],
			[variable("tcp://docker:2375")],
		),
		"want": set(),
	},
	"an empty TLS directory": {
		"job": job([dind], [variable(" ")], []),
		"want": {uses("docker:dind"), insecure("the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off")},
	},
	"the non-TLS port": {
		"job": job([dind], [], [variable("tcp://docker:2375")]),
		"want": {uses("docker:dind"), insecure($"the `DOCKER_HOST` variable {plain("tcp://docker:2375")}")},
	},
	"both": {
		"job": job([dind], [variable("")], [variable("tcp://localhost:2375")]),
		"want": {
			uses("docker:dind"),
			insecure($"the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` {plain("tcp://localhost:2375")}"),
		},
	},
	"a digest after a dind tag": {
		"job": job([service("docker:27-dind@sha256:abc", "docker", "27-dind")], [], []),
		"want": {uses("docker:27-dind@sha256:abc")},
	},
	"the root's TLS directory is empty, though the job sets one": {
		"job": job([dind], [variable("/certs")], []),
		"root": root([variable("")], []),
		"want": {uses("docker:dind"), insecure("the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off")},
	},
	"the root's host is plain, though the job's uses TLS": {
		"job": job([dind], [], [variable("tcp://docker:2376")]),
		"root": root([], [variable("tcp://docker:2375")]),
		"want": {uses("docker:dind"), insecure($"the `DOCKER_HOST` variable {plain("tcp://docker:2375")}")},
	},
	"the root's TLS directory isn't inherited": {
		"job": refusing(job([dind], [], []), "tls_certdir"),
		"root": root([variable("")], [variable("tcp://docker:2375")]),
		"want": {uses("docker:dind"), insecure($"the `DOCKER_HOST` variable {plain("tcp://docker:2375")}")},
	},
	"the root's host isn't inherited": {
		"job": refusing(job([dind], [], []), "docker_host"),
		"root": root([], [variable("tcp://docker:2375")]),
		"want": {uses("docker:dind")},
	},
	"TLS on": {"job": job([dind], [variable("/certs")], [variable("tcp://docker:2376")]), "want": {uses("docker:dind")}},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {
		"config": {"detect_insecure_daemon": true},
		"root": object.get(tc, "root", no_root),
		"jobs": [tc.job],
	}
	{f.message | some f in found} == tc.want
}

test_insecure_daemon_off if {
	jobs := [job([dind], [variable("")], [])]
	found := policy.deny with input as {"config": {"detect_insecure_daemon": false}, "root": no_root, "jobs": jobs}
	{f.code | some f in found} == {"GL-CI-SERVICES-1"}
}

test_finding_fields if {
	jobs := [job([dind], [variable("")], [])]
	found := policy.deny with input as {"config": {"detect_insecure_daemon": true}, "root": no_root, "jobs": jobs}
	{[f.code, f.job, f.file, f.line] | some f in found} == {
		["GL-CI-SERVICES-1", "build", ".gitlab-ci.yml", 6],
		["GL-CI-SERVICES-2", "build", "ci/a.yml", 4],
	}
}
