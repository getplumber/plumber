package gitlab.ci.image.authorized_sources_test

import data.gitlab.ci.image.authorized_sources as policy

image(source, official) := {
	"ref": source,
	"job": "build",
	"file": ".gitlab-ci.yml",
	"line": 3,
	"resolved": true,
	"source": source,
	"tag": "1",
	"digest": "",
	"official": official,
}

untagged(source) := object.union(image(source, true), {"tag": ""})

trusting := {
	"trusted_urls": ["docker.io/library/*", "registry.example.com/team/*"],
	"trust_docker_hub_official_images": true,
}

untrusting := object.union(trusting, {"trust_docker_hub_official_images": false})

cases := {
	"a source that matches a pattern": {
		"config": untrusting,
		"images": [image("registry.example.com/team/app:1", false)],
		"want": set(),
	},
	"a source no pattern matches": {
		"config": trusting,
		"images": [image("ghcr.io/acme/tool:2", false)],
		"want": {"ghcr.io/acme/tool:2"},
	},
	"an official image, trusted": {
		"config": trusting,
		"images": [image("docker.io/alpine:latest", true)],
		"want": set(),
	},
	"an official image, not trusted": {
		"config": untrusting,
		"images": [image("docker.io/alpine:latest", true)],
		"want": {"docker.io/alpine:latest"},
	},
	"an image whose variables aren't resolved": {
		"config": untrusting,
		"images": [object.union(image("", false), {"ref": "$CI_REGISTRY/app:1", "resolved": false})],
		"want": set(),
	},
	"an untagged image is matched with latest": {
		"config": {"trusted_urls": ["docker.io/alpine:latest"], "trust_docker_hub_official_images": false},
		"images": [untagged("docker.io/alpine")],
		"want": set(),
	},
	"an untagged image is reported with latest": {
		"config": {"trusted_urls": [], "trust_docker_hub_official_images": false},
		"images": [untagged("docker.io/alpine")],
		"want": {"docker.io/alpine:latest"},
	},
	"no pattern": {
		"config": {"trusted_urls": [], "trust_docker_hub_official_images": false},
		"images": [image("registry.example.com/team/app:1", false)],
		"want": {"registry.example.com/team/app:1"},
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": tc.config, "images": tc.images}
	{split(f.message, "`")[3] | some f in found} == tc.want
}

test_finding_fields if {
	found := policy.deny with input as {"config": untrusting, "images": [image("ghcr.io/acme/tool:2", false)]}
	found == {{
		"code": "GL-CI-IMAGE-1",
		"file": ".gitlab-ci.yml",
		"line": 3,
		"job": "build",
		"image": "ghcr.io/acme/tool:2",
		"message": "Job `build` uses image `ghcr.io/acme/tool:2` from an unauthorized source.",
	}}
}
