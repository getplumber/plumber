package gitlab

import (
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

// #662: a service pinned by digest was cut at the last colon, the one in
// `sha256:<hex>`, so `docker:27-dind@sha256:<hex>` was named
// `docker:27-dind@sha256` and the Docker-in-Docker rule (ISSUE-412/413),
// which needs the name `docker` and a dind tag, no longer saw it.
func TestSplitServiceRef_DigestAndRegistryPort(t *testing.T) {
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	cases := []struct {
		ref  string
		want ir.Image
	}{
		{"docker:27-dind", ir.Image{Name: "docker", Tag: "27-dind"}},
		{"docker:27-dind@" + digest, ir.Image{Name: "docker", Tag: "27-dind", Digest: digest}},
		{"docker@" + digest, ir.Image{Name: "docker", Digest: digest}},
		{"postgres", ir.Image{Name: "postgres"}},
		{"registry.example.com:5000/group/docker:dind", ir.Image{Name: "registry.example.com:5000/group/docker", Tag: "dind"}},
		{"registry.example.com:5000/group/docker", ir.Image{Name: "registry.example.com:5000/group/docker"}},
		{"registry.example.com:5000/group/docker:dind@" + digest, ir.Image{Name: "registry.example.com:5000/group/docker", Tag: "dind", Digest: digest}},
	}
	for _, c := range cases {
		if got := splitServiceRef(c.ref); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.ref, got, c.want)
		}
	}

	// Both list forms GitLab accepts go through the same parser.
	services := extractGitLabServices([]any{
		"docker:27-dind@" + digest,
		map[any]any{"name": "docker:dind@" + digest, "alias": "docker"},
	})
	if len(services) != 2 || services[0].Name != "docker" || services[0].Tag != "27-dind" ||
		services[1].Name != "docker" || services[1].Tag != "dind" {
		t.Fatalf("services parsed wrong: %+v", services)
	}
}
