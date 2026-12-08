package lib.images_test

import data.lib.images

config := {
	"tags": ["latest", "dev*"],
	"must_be_pinned_by_digest": true,
	"exempt_images": ["debian", "ghcr.io/acme/*"],
}

image(ref) := {"ref": ref, "job": "build", "file": "ci.yml", "line": 3, "unresolved": false, "default_tag": "latest"}

codes(found) := {[f.code, f.tag] | some f in found}

test_parse_tag if images.parse("node:22", "") == {"name": "node", "tag": "22", "digest": ""}

test_parse_digest if images.parse("node@sha256:ab", "") == {"name": "node", "tag": "", "digest": "sha256:ab"}

test_parse_tag_and_digest if {
	images.parse("node:22@sha256:ab", "") == {"name": "node:22", "tag": "", "digest": "sha256:ab"}
}

test_parse_registry_port if {
	images.parse("localhost:5000/app", "latest") == {"name": "localhost:5000/app", "tag": "latest", "digest": ""}
}

test_parse_registry_port_and_tag if {
	images.parse("localhost:5000/app:1", "") == {"name": "localhost:5000/app", "tag": "1", "digest": ""}
}

test_parse_untagged if images.parse("node", "") == {"name": "node", "tag": "", "digest": ""}

test_canonical_repo if {
	images.canonical_repo("debian") == "docker.io/library/debian"
	images.canonical_repo("acme/app") == "docker.io/acme/app"
	images.canonical_repo("index.docker.io/acme/app") == "docker.io/acme/app"
	images.canonical_repo("docker.io/debian") == "docker.io/library/debian"
	images.canonical_repo("ghcr.io/acme/app") == "ghcr.io/acme/app"
	images.canonical_repo("localhost/app") == "localhost/app"
	images.canonical_repo("${REGISTRY}/app") == "$REGISTRY/app"
}

test_forbidden_tag_and_no_digest if {
	codes(images.findings([image("node:latest")], config)) == {["ISSUE-102", "latest"], ["ISSUE-103", "latest"]}
}

test_forbidden_tag_glob if {
	codes(images.findings([image("node:dev-1")], config)) == {["ISSUE-102", "dev-1"], ["ISSUE-103", "dev-1"]}
}

test_default_tag if {
	codes(images.findings([image("node")], config)) == {["ISSUE-102", "latest"], ["ISSUE-103", "latest"]}
}

test_version_tag_no_digest if codes(images.findings([image("node:22")], config)) == {["ISSUE-103", "22"]}

test_digest_passes if images.findings([image("node:22@sha256:ab")], config) == set()

test_digest_not_required if {
	codes(images.findings([image("node:latest")], {"tags": ["latest"]})) == {["ISSUE-102", "latest"]}
}

test_unresolved_skipped if {
	img := object.union(image("node:latest"), {"unresolved": true})
	images.findings([img], config) == set()
}

test_exempt_on_forbidden_tag if {
	images.findings([image("docker.io/library/debian:latest"), image("ghcr.io/acme/tool:dev")], config) == set()
}

test_exempt_only_on_forbidden_tag if codes(images.findings([image("debian:12")], config)) == {["ISSUE-103", "12"]}

test_exempt_glob_host if {
	cfg := object.union(config, {"exempt_images": ["*/acme/tool"]})
	images.findings([image("ghcr.io/acme/tool:latest")], cfg) == set()
}

test_finding_fields if {
	some f in images.findings([image("node:latest")], config)
	f.code == "ISSUE-102"
	f == {
		"code": "ISSUE-102",
		"severity": "medium",
		"file": "ci.yml",
		"line": 3,
		"job": "build",
		"image": "node:latest",
		"tag": "latest",
		"message": "Job `build` uses the forbidden tag `latest` of image `node:latest`.",
	}
}

test_no_config if images.findings([image("node:latest")], {}) == set()
