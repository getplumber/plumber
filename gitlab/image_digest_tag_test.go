package gitlab

import (
	"testing"

	"github.com/sirupsen/logrus"
)

// #663: a reference pinned by digest used to be split on every colon, so
// `node:latest@sha256:<hex>` got the tag `latest@sha256` and
// `node@sha256:<hex>` the name `node@sha256`. A digest-pinned reference now
// keeps its real name and no tag (as on GitHub), and imageFromInfo still
// reads the digest from the link.
func TestParseImageReference_DigestPinnedReferences(t *testing.T) {
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	l := logrus.NewEntry(logrus.New())

	cases := []struct {
		link, registry, name, tag string
	}{
		{"node:20", "docker.io", "node", "20"},
		{"node", "docker.io", "node", ""},
		{"node:latest@" + digest, "docker.io", "node", ""},
		{"node@" + digest, "docker.io", "node", ""},
		{"library/node:20@" + digest, "docker.io", "library/node", ""},
		{"registry.example.com/team/app:1.2.3@" + digest, "registry.example.com", "team/app", ""},
		{"registry.example.com:5000/team/app:1.2.3", "registry.example.com:5000", "team/app", "1.2.3"},
		{"localhost:5000/app@" + digest, "localhost:5000", "app", ""},
	}
	for _, c := range cases {
		info := &GitlabPipelineImageInfo{Link: c.link}
		info.parseImageLink(l)
		if info.Registry != c.registry || info.Name != c.name || info.Tag != c.tag {
			t.Errorf("%s: got registry=%q name=%q tag=%q, want %q %q %q",
				c.link, info.Registry, info.Name, info.Tag, c.registry, c.name, c.tag)
		}
		img := imageFromInfo(*info)
		wantDigest := ""
		if len(c.link) > len(digest) && c.link[len(c.link)-len(digest):] == digest {
			wantDigest = digest
		}
		if img.Digest != wantDigest {
			t.Errorf("%s: digest %q, want %q", c.link, img.Digest, wantDigest)
		}
	}
}
