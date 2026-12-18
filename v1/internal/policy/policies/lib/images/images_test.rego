package lib.images_test

import data.lib.images

config := {
	"tags": ["latest", "dev*"],
	"must_be_pinned_by_digest": true,
	"exempt_images": ["debian", "ghcr.io/acme/*"],
}

image(ref) := {"ref": ref, "job": "build", "file": "ci.yml", "line": 3, "unresolved": false}

codes(found) := {[f.code, f.tag] | some f in found}

test_parse_tag if images.parse("node:22") == {"name": "node", "tag": "22", "digest": ""}

test_parse_digest if images.parse("node@sha256:ab") == {"name": "node", "tag": "", "digest": "sha256:ab"}

test_parse_tag_and_digest if {
	images.parse("node:22@sha256:ab") == {"name": "node:22", "tag": "", "digest": "sha256:ab"}
}

test_parse_registry_port if {
	images.parse("localhost:5000/app") == {"name": "localhost:5000/app", "tag": "latest", "digest": ""}
}

test_parse_registry_port_and_tag if {
	images.parse("localhost:5000/app:1") == {"name": "localhost:5000/app", "tag": "1", "digest": ""}
}

test_parse_untagged if images.parse("node") == {"name": "node", "tag": "latest", "digest": ""}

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
		"file": "ci.yml",
		"line": 3,
		"job": "build",
		"image": "node:latest",
		"tag": "latest",
		"message": "Job `build` uses the forbidden tag `latest` of image `node:latest`.",
	}
}

test_no_config if images.findings([image("node:latest")], {}) == set()

sources := {"trusted_urls": ["docker.io/library/*"], "trust_docker_hub_official_images": true}

untrusted(ref) := {f.message | some f in images.untrusted([image(ref)], sources)}

test_full_ref_docker_hub if {
	ref := images.full_ref("node")
	ref == {"registry": "docker.io", "name": "node", "full": "docker.io/node:latest"}
}

test_full_ref_registry if {
	images.full_ref("localhost:5000/team/app:1").full == "localhost:5000/team/app:1"
	images.full_ref("index.docker.io/acme/app:1").full == "docker.io/acme/app:1"
	images.full_ref("acme/app:1").full == "docker.io/acme/app:1"
	images.full_ref("localhost/app").full == "localhost/app:latest"
}

test_full_ref_empty_tag if images.full_ref("node:").full == "docker.io/node"

test_full_ref_digest if {
	images.full_ref("node@sha256:ab").full == "docker.io/node@sha256:ab"
	images.full_ref("node:22@sha256:ab").full == "docker.io/node:22@sha256:ab"
}

test_untrusted if {
	untrusted("ghcr.io/acme/app:1") == {"Job `build` uses image `ghcr.io/acme/app:1` from an unauthorized source."}
}

test_trusted_pattern if untrusted("docker.io/library/node:22") == set()

test_variable_in_pattern if {
	count(images.untrusted([image("registry.example.com/app:1")], {"trusted_urls": ["${REGISTRY}/*"]})) == 1
}

test_untrusted_unresolved_skipped if {
	images.untrusted([object.union(image("$REGISTRY/app:1"), {"unresolved": true})], sources) == set()
}

test_trusted_official if untrusted("node:22") == set()

test_official_not_trusted if count(images.untrusted([image("node:22")], {"trusted_urls": []})) == 1
