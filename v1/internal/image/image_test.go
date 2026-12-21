package image

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ref  string
		want Reference
	}{
		{name: "tag", ref: "node:22", want: Reference{Name: "node", Tag: "22"}},
		{name: "digest", ref: "node@sha256:ab", want: Reference{Name: "node", Digest: "sha256:ab"}},
		{name: "tag and digest", ref: "node:22@sha256:ab", want: Reference{Name: "node:22", Digest: "sha256:ab"}},
		{name: "registry port", ref: "localhost:5000/app", want: Reference{Name: "localhost:5000/app"}},
		{name: "registry port and tag", ref: "localhost:5000/app:1", want: Reference{Name: "localhost:5000/app", Tag: "1"}},
		{name: "untagged", ref: "node", want: Reference{Name: "node"}},
		{name: "two at signs", ref: "a@b@c:1", want: Reference{Name: "a@b@c", Tag: "1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Parse(tt.ref))
		})
	}
}

func TestRepository(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		image string
		want  string
	}{
		{name: "official image", image: "debian", want: "docker.io/library/debian"},
		{name: "Docker Hub namespace", image: "acme/app", want: "docker.io/acme/app"},
		{name: "Docker Hub alias", image: "index.docker.io/acme/app", want: "docker.io/acme/app"},
		{name: "official image on docker.io", image: "docker.io/debian", want: "docker.io/library/debian"},
		{name: "another registry", image: "ghcr.io/acme/app", want: "ghcr.io/acme/app"},
		{name: "localhost", image: "localhost/app", want: "localhost/app"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Repository(tt.image))
		})
	}
}

func TestPattern(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		pattern string
		want    string
	}{
		{name: "official image", pattern: "debian", want: "docker.io/library/debian"},
		{name: "glob in the path", pattern: "ghcr.io/acme/*", want: "ghcr.io/acme/*"},
		{name: "glob in the host", pattern: "*/acme/tool", want: "*/acme/tool"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Pattern(tt.pattern))
		})
	}
}
