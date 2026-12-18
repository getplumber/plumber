package gitlab.pipeline.docker_in_docker_test

import data.gitlab.pipeline.docker_in_docker as policy

# regal ignore:unresolved-reference
inputs := policy.testdata

test_docker_in_docker if {
	deny := policy.deny with input as inputs.dind
	{[f.code, f.job, f.file, f.line] | some f in deny; f.code == "ISSUE-412"} == {
		["ISSUE-412", "dind", ".gitlab-ci.yml", 6],
		["ISSUE-412", "certdir", "ci/a.yml", 2],
		["ISSUE-412", "both", ".gitlab-ci.yml", 11],
		["ISSUE-412", "tls", ".gitlab-ci.yml", 16],
	}
}

insecure(job, detail) := $"Job `{job}` runs Docker-in-Docker with an insecure daemon: {detail}."

certdir := "the `DOCKER_TLS_CERTDIR` variable is empty"

plain(host) := $"uses the non-TLS port 2375 (`{host}`)"

test_insecure_daemon if {
	deny := policy.deny with input as inputs.dind
	{[f.job, f.file, f.line, f.message] | some f in deny; f.code == "ISSUE-413"} == {
		["dind", ".gitlab-ci.yml", 2, insecure("dind", $"the `DOCKER_HOST` variable {plain("tcp://docker:2375")}")],
		["certdir", "ci/a.yml", 4, insecure("certdir", $"{certdir} and `DOCKER_HOST` {plain("tcp://docker:2375")}")],
		["both", ".gitlab-ci.yml", 13, insecure("both", $"{certdir} and `DOCKER_HOST` {plain("tcp://localhost:2375")}")],
	}
}

test_only_certdir if {
	deny := policy.deny with input as inputs.dind with input.ci.variables as {}
	{[f.job, f.message] | some f in deny; f.code == "ISSUE-413"} == {
		["certdir", insecure("certdir", $"{certdir}, so TLS is off")],
		["both", insecure("both", $"{certdir} and `DOCKER_HOST` {plain("tcp://localhost:2375")}")],
	}
}

test_insecure_daemon_off if {
	deny := policy.deny with input as inputs.dind with input.config.detect_insecure_daemon as false
	{f.code | some f in deny} == {"ISSUE-412"}
}
