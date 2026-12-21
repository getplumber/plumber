package lib.container_test

import data.lib.container

config := {
	"tags": ["latest", "dev*"],
	"exempt_images": ["docker.io/library/debian", "ghcr.io/acme/*"],
}

forbidden_cases := {
	"a listed tag": {"tag": "latest", "want": true},
	"a tag that matches a glob": {"tag": "dev-1", "want": true},
	"an allowed tag": {"tag": "22", "want": false},
	"no tag": {"tag": "", "want": false},
}

test_forbidden[name] if {
	some name, tc in forbidden_cases
	got := count({1 | container.forbidden(tc.tag, config.tags)}) == 1
	got == tc.want
}

exempt_cases := {
	"a listed repository on a forbidden tag": {"repository": "docker.io/library/debian", "tag": "latest", "want": true},
	"a repository that matches a glob": {"repository": "ghcr.io/acme/tool", "tag": "dev", "want": true},
	"a listed repository on an allowed tag": {"repository": "docker.io/library/debian", "tag": "12", "want": false},
	"a repository not listed": {"repository": "docker.io/library/node", "tag": "latest", "want": false},
}

test_exempt[name] if {
	some name, tc in exempt_cases
	got := count({1 | container.exempt(tc.repository, tc.tag, config)}) == 1
	got == tc.want
}

tag_cases := {
	"a tag": {"image": {"tag": "22", "digest": ""}, "want": "22"},
	"a digest": {"image": {"tag": "", "digest": "sha256:ab"}, "want": ""},
	"neither runs latest": {"image": {"tag": "", "digest": ""}, "want": "latest"},
}

test_tag[name] if {
	some name, tc in tag_cases
	container.tag(tc.image) == tc.want
}
