// Package image reads image references and builds the input of the forbidden tag checks of both providers.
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

func ParseReference(ref string) Reference {
	if name, digest, ok := strings.Cut(ref, "@"); ok && !strings.Contains(digest, "@") {
		return Reference{Name: name, Digest: digest}
	}
	if name, tag, ok := strings.CutLast(ref, ":"); ok && !strings.Contains(tag, "/") {
		return Reference{Name: name, Tag: tag}
	}
	return Reference{Name: ref}
}

func NameAndTag(ref string) (name, tag string) {
	parsed := ParseReference(strings.ToLower(ref))
	if parsed.Digest != "" {
		parsed = ParseReference(parsed.Name)
	}
	return parsed.Name, parsed.Tag
}

const (
	dockerHub         = "docker.io"
	officialNamespace = "library/"
)

var hubAliases = []string{"index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"}

func splitRegistry(name string) (registry, rest string) {
	host, after, ok := strings.Cut(name, "/")
	switch {
	case !ok || !registryHost(host):
		return dockerHub, name
	case slices.Contains(hubAliases, host):
		return dockerHub, after
	}
	return host, after
}

func RepositoryKey(ref string) string {
	registry, rest := splitRegistry(ref)
	if i := strings.IndexAny(rest, ":@"); i >= 0 {
		rest = rest[:i]
	}
	return registry + "/" + rest
}

func official(registry, rest string) bool {
	return registry == dockerHub && !strings.Contains(strings.TrimPrefix(rest, officialNamespace), "/")
}

func canonicalRepository(name string) string {
	registry, rest := splitRegistry(name)
	if official(registry, rest) {
		rest = officialNamespace + strings.TrimPrefix(rest, officialNamespace)
	}
	return registry + "/" + rest
}

func SourceOf(ref string) (source string, isOfficial bool) {
	registry, rest := splitRegistry(ref)
	return registry + "/" + rest, official(registry, rest)
}

func SourcePatterns(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, pattern := range patterns {
		out = append(out, pattern)
		if withRegistry, _ := SourceOf(pattern); withRegistry != pattern {
			out = append(out, withRegistry)
		}
	}
	return out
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
