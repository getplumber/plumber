package github.workflow.services.docker_in_docker_test

import data.github.workflow.services.docker_in_docker as policy

dind := [
	"GH-WORKFLOW-SERVICES-1", 6,
	"Job `build` uses the Docker-in-Docker service `docker:27-dind`.",
]

insecure := [
	"GH-WORKFLOW-SERVICES-2", 9,
	concat("", [
		"Job `build` runs Docker-in-Docker with an insecure daemon: ",
		"the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off.",
	]),
]

cases := {
	"with TLS": {"tag": "27-dind", "certdir": "/certs", "detect": true, "want": {dind}},
	"without TLS": {"tag": "27-dind", "certdir": "", "detect": true, "want": {dind, insecure}},
	"without TLS, not asked for": {"tag": "27-dind", "certdir": "", "detect": false, "want": {dind}},
	"another service": {"tag": "27", "certdir": "", "detect": true, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {
		"config": {"detect_insecure_daemon": tc.detect},
		"jobs": [{
			"name": "build",
			"file": "ci.yml",
			"services": [{
				"line": 6, "ref": $"docker:{tc.tag}", "name": "docker", "tag": tc.tag,
				"tls_certdir": [{"line": 9, "value": tc.certdir}],
			}],
			"docker_host": [],
		}],
	}
	{[f.code, f.line, f.message] | some f in found; f.file == "ci.yml"; f.job == "build"} == tc.want
}
