package container

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseReference(t *testing.T) {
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
			assert.Equal(t, tt.want, ParseReference(tt.ref))
		})
	}
}

func TestCanonicalRepository(t *testing.T) {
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
			assert.Equal(t, tt.want, canonicalRepository(tt.image))
		})
	}
}

func TestImageSource(t *testing.T) {
	t.Parallel()
	type want struct {
		source   string
		official bool
	}
	tests := []struct {
		name string
		ref  string
		want want
	}{
		{name: "official image, untagged: no tag is added", ref: "node", want: want{source: "docker.io/node", official: true}},
		{name: "Docker Hub namespace", ref: "acme/app:1", want: want{source: "docker.io/acme/app:1"}},
		{name: "Docker Hub alias", ref: "index.docker.io/acme/app:1", want: want{source: "docker.io/acme/app:1"}},
		{name: "library isn't added", ref: "docker.io/library/node:22", want: want{source: "docker.io/library/node:22"}},
		{name: "registry with a port", ref: "localhost:5000/team/app:1", want: want{source: "localhost:5000/team/app:1"}},
		{name: "localhost", ref: "localhost/app", want: want{source: "localhost/app"}},
		{name: "digest", ref: "node@sha256:ab", want: want{source: "docker.io/node@sha256:ab", official: true}},
		{name: "tag and digest", ref: "node:22@sha256:ab", want: want{source: "docker.io/node:22@sha256:ab", official: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source, official := imageSource(tt.ref)
			assert.Equal(t, tt.want, want{source: source, official: official})
		})
	}
}

func TestRepositoryKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		ref  string
		want want
	}{
		{"zricethezav/gitleaks:$TAG", want{"docker.io/zricethezav/gitleaks"}},
		{"alpine", want{"docker.io/alpine"}},
		{"docker.io/zricethezav/gitleaks:v8", want{"docker.io/zricethezav/gitleaks"}},
		{"index.docker.io/zricethezav/gitleaks", want{"docker.io/zricethezav/gitleaks"}},
		{"ghcr.io/gitleaks/gitleaks@sha256:abc", want{"ghcr.io/gitleaks/gitleaks"}},
		{"localhost:5000/scan", want{"localhost:5000/scan"}},
		{"localhost/scan", want{"localhost/scan"}},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{key: RepositoryKey(tt.ref)})
		})
	}
}

func TestCanonicalPattern(t *testing.T) {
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
			assert.Equal(t, tt.want, canonicalPattern(tt.pattern))
		})
	}
}

func TestNameAndTag(t *testing.T) {
	t.Parallel()
	type want struct {
		name, tag string
	}
	tests := []struct {
		ref  string
		want want
	}{
		{ref: "Docker:DIND", want: want{name: "docker", tag: "dind"}},
		{ref: "ghcr.io/acme/docker:27-dind@sha256:abc", want: want{name: "ghcr.io/acme/docker", tag: "27-dind"}},
		{ref: "docker@sha256:abc", want: want{name: "docker"}},
	}
	for _, tt := range tests {
		t.Run(tt.ref, func(t *testing.T) {
			t.Parallel()
			name, tag := NameAndTag(tt.ref)
			assert.Equal(t, tt.want, want{name: name, tag: tag})
		})
	}
}
