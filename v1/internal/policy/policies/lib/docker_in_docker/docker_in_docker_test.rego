package lib.docker_in_docker_test

import data.lib.docker_in_docker

services := {
	"docker:dind": {"services": [["docker", "dind"]], "want": {"dind"}},
	"latest from another registry": {"services": [["registry.example.com/docker", "latest"]], "want": {"latest"}},
	"the first of two": {"services": [["redis", "7"], ["docker", "24-dind"], ["docker", "dind"]], "want": {"24-dind"}},
	"others": {"services": [["docker", ""], ["docker", "24"], ["mydocker", "dind"]], "want": set()},
}

test_service[name] if {
	some name, tc in services
	found := [{"name": s[0], "tag": s[1]} | some s in tc.services]
	{s.tag | s := docker_in_docker.service(found)} == tc.want
}

daemons := {
	"no variable": {"certdir": [], "host": [], "want": set()},
	"TLS on": {"certdir": ["/certs"], "host": ["tcp://docker:2376"], "want": set()},
	"an empty TLS directory": {
		"certdir": ["/certs", " "], "host": [],
		"want": {"the `DOCKER_TLS_CERTDIR` variable is empty, so TLS is off"},
	},
	"the non-TLS port": {
		"certdir": [], "host": ["tcp://docker:2375"],
		"want": {"the `DOCKER_HOST` variable uses the non-TLS port 2375 (`tcp://docker:2375`)"},
	},
	"both": {
		"certdir": [""], "host": ["tcp://a:2375"],
		"want": {"the `DOCKER_TLS_CERTDIR` variable is empty and `DOCKER_HOST` uses the non-TLS port 2375 (`tcp://a:2375`)"},
	},
}

test_insecure[name] if {
	some name, tc in daemons
	job := {"tls_certdir": [{"value": v} | some v in tc.certdir], "docker_host": [{"value": v} | some v in tc.host]}
	{i.detail | i := docker_in_docker.insecure(job)} == tc.want
}

test_unsafe if {
	scope := {
		"tls_certdir": [{"value": "/certs"}, {"value": ""}, {"value": " "}],
		"docker_host": [{"value": "tcp://a:2376"}, {"value": "tcp://b:2375"}, {"value": "tcp://c:2375"}],
	}
	docker_in_docker.unsafe(scope) == {"tls_certdir": [{"value": ""}], "docker_host": [{"value": "tcp://b:2375"}]}
	docker_in_docker.unsafe({"tls_certdir": [], "docker_host": []}) == {"tls_certdir": [], "docker_host": []}
}
