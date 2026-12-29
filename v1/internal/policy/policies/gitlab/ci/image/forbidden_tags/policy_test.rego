package gitlab.ci.image.forbidden_tags_test

import data.gitlab.ci.image.forbidden_tags as policy

image(ref, tag, digest, repository) := {
	"ref": ref,
	"job": "build",
	"file": "ci.yml",
	"line": 3,
	"tag": tag,
	"digest": digest,
	"repository": repository,
	"resolved": true,
}

node(tag) := image($"node:{tag}", tag, "", "docker.io/library/node")

pinned := {
	"tags": ["latest", "dev*"],
	"must_be_pinned_by_digest": true,
	"exempt_images": ["docker.io/library/debian", "ghcr.io/acme/*"],
}

unpinned := object.union(pinned, {"must_be_pinned_by_digest": false})

cases := {
	"a forbidden tag, and no digest": {
		"config": pinned,
		"images": [node("latest")],
		"want": {["GL-CI-IMAGE-2", "latest"], ["GL-CI-IMAGE-3", "latest"]},
	},
	"a tag that matches a glob": {
		"config": pinned,
		"images": [node("dev-1")],
		"want": {["GL-CI-IMAGE-2", "dev-1"], ["GL-CI-IMAGE-3", "dev-1"]},
	},
	"an allowed tag, and no digest": {
		"config": pinned,
		"images": [node("22")],
		"want": {["GL-CI-IMAGE-3", "22"]},
	},
	"a digest": {
		"config": pinned,
		"images": [image("node@sha256:ab", "", "sha256:ab", "docker.io/library/node")],
		"want": set(),
	},
	"no digest required": {
		"config": unpinned,
		"images": [node("latest")],
		"want": {["GL-CI-IMAGE-2", "latest"]},
	},
	"an exempt repository on a forbidden tag": {
		"config": pinned,
		"images": [
			image("debian:latest", "latest", "", "docker.io/library/debian"),
			image("ghcr.io/acme/tool:dev", "dev", "", "ghcr.io/acme/tool"),
		],
		"want": set(),
	},
	"an exempt repository on an allowed tag": {
		"config": pinned,
		"images": [image("debian:12", "12", "", "docker.io/library/debian")],
		"want": {["GL-CI-IMAGE-3", "12"]},
	},
	"an image whose variables aren't resolved": {
		"config": pinned,
		"images": [object.union(node("latest"), {"resolved": false})],
		"want": set(),
	},
	"an untagged image runs latest": {
		"config": pinned,
		"images": [image("node", "", "", "docker.io/library/node")],
		"want": {["GL-CI-IMAGE-2", "latest"], ["GL-CI-IMAGE-3", "latest"]},
	},
	"no image": {
		"config": pinned,
		"images": [],
		"want": set(),
	},
}

test_deny[name] if {
	some name, tc in cases
	found := policy.deny with input as {"config": tc.config, "images": tc.images}
	{[f.code, f.tag] | some f in found} == tc.want
}

test_finding_fields if {
	found := policy.deny with input as {"config": unpinned, "images": [node("latest")]}
	found == {{
		"code": "GL-CI-IMAGE-2",
		"file": "ci.yml",
		"line": 3,
		"job": "build",
		"image": "node:latest",
		"tag": "latest",
		"refs": ["node:latest"],
		"message": "Job `build` uses the forbidden tag `latest` of image `node:latest`.",
	}}
}
