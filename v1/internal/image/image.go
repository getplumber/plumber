package image

import (
	"slices"
	"strings"
)

type Reference struct {
	Name   string
	Tag    string
	Digest string
}

func Parse(ref string) Reference {
	if name, digest, ok := strings.Cut(ref, "@"); ok && !strings.Contains(digest, "@") {
		return Reference{Name: name, Digest: digest}
	}
	if name, tag, ok := strings.CutLast(ref, ":"); ok && !strings.Contains(tag, "/") {
		return Reference{Name: name, Tag: tag}
	}
	return Reference{Name: ref}
}

const dockerHub = "docker.io"

var hubAliases = []string{"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}

func Repository(name string) string {
	repo := name
	host, rest, ok := strings.Cut(repo, "/")
	switch {
	case ok && slices.Contains(hubAliases, host):
		repo = dockerHub + "/" + rest
	case !ok || !registryHost(host):
		repo = dockerHub + "/" + repo
	}
	if rest, ok := strings.CutPrefix(repo, dockerHub+"/"); ok && !strings.Contains(rest, "/") {
		return dockerHub + "/library/" + rest
	}
	return repo
}

func Pattern(pattern string) string {
	first, _, _ := strings.Cut(pattern, "/")
	if strings.ContainsAny(first, "*?[{") {
		return pattern
	}
	return Repository(pattern)
}

func registryHost(segment string) bool {
	return segment == "localhost" || strings.ContainsAny(segment, ".:")
}
