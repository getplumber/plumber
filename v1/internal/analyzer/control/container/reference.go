package container

import (
	"slices"
	"strings"
)

type reference struct {
	Name   string
	Tag    string
	Digest string
}

func parseReference(ref string) reference {
	if name, digest, ok := strings.Cut(ref, "@"); ok && !strings.Contains(digest, "@") {
		return reference{Name: name, Digest: digest}
	}
	if name, tag, ok := strings.CutLast(ref, ":"); ok && !strings.Contains(tag, "/") {
		return reference{Name: name, Tag: tag}
	}
	return reference{Name: ref}
}

const dockerHub = "docker.io"

var hubAliases = []string{"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}

func canonicalRepository(name string) string {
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

func imageSource(ref string) (source string, official bool) {
	registry, rest := dockerHub, ref
	if host, after, ok := strings.Cut(ref, "/"); ok && registryHost(host) {
		registry, rest = host, after
		if slices.Contains(hubAliases, host) {
			registry = dockerHub
		}
	}
	r := parseReference(rest)
	source = registry + "/" + r.Name
	switch {
	case r.Tag != "":
		source += ":" + r.Tag
	case r.Digest == "":
		source += ":latest"
	}
	if r.Digest != "" {
		source += "@" + r.Digest
	}
	return source, registry == dockerHub && !strings.Contains(r.Name, "/")
}

func canonicalPattern(pattern string) string {
	first, _, _ := strings.Cut(pattern, "/")
	if strings.ContainsAny(first, "*?[{") {
		return pattern
	}
	return canonicalRepository(pattern)
}

func registryHost(segment string) bool {
	return segment == "localhost" || strings.ContainsAny(segment, ".:")
}
