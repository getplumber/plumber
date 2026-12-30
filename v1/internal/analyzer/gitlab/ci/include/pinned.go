package include

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type pinnedInput struct {
	Includes []externalInclude `json:"includes"`
	Host     string            `json:"host"`
	Project  string            `json:"project"`
	Group    string            `json:"group"`
	Config   pinnedSettings    `json:"config"`
}

type externalInclude struct {
	Kind       string `json:"kind"`
	Source     string `json:"source"`
	Address    string `json:"address"`
	Ref        string `json:"ref"`
	Version    string `json:"version"`
	Integrity  string `json:"integrity"`
	DotSegment bool   `json:"dot_segment"`
	File       string `json:"file"`
	Line       int    `json:"line"`
}

type pinnedSettings struct {
	TrustedSources    []string `json:"trusted_sources"`
	TrustSameGroup    bool     `json:"trust_same_group"`
	ForbiddenVersions []string `json:"forbidden_versions"`
}

func Pinned(cfg configci.PinnedIncludes, forbidden configci.ForbiddenVersions) check.Check {
	ck := check.New("pinned", "gitlab.ci.include.pinned", cfg, func(doc *document.Document) (any, error) {
		return pinnedOf(doc, cfg, forbidden), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.Project), check.Optional(need.SettingsVariables))
	if cfg.TrustSameGroup {
		ck = ck.WarnsOffline("the GitLab host and project aren't known without "+document.HostVariable+" and "+document.ProjectVariable+
			", so the trust_same_group of pinned trusts no include", document.HostVariable, document.ProjectVariable)
	}
	return ck
}

func pinnedOf(doc *document.Document, cfg configci.PinnedIncludes, forbidden configci.ForbiddenVersions) pinnedInput {
	known := predefined(doc.Project)
	group, _, _ := strings.Cut(known[document.ProjectVariable], "/")
	in := pinnedInput{
		Includes: []externalInclude{}, Host: known[document.HostVariable], Project: known[document.ProjectVariable], Group: group,
		Config: pinnedSettings{TrustedSources: []string{}, TrustSameGroup: cfg.TrustSameGroup, ForbiddenVersions: []string{}},
	}
	for _, pattern := range cfg.TrustedSources {
		in.Config.TrustedSources = append(in.Config.TrustedSources, strings.ToLower(expand(pattern, known)))
	}
	if forbidden.Enabled {
		in.Config.ForbiddenVersions = forbiddenPatterns(doc, forbidden)
	}
	for _, inc := range doc.CI.Includes {
		source, address := inc.Source(), projectOf(inc, known)
		switch inc.Plumber.Kind {
		case "remote":
			source = withoutSecrets(expand(inc.Location, known))
			address = strings.ToLower(source)
			if _, rest, found := strings.Cut(address, "://"); found {
				address = rest
			}
		case model.ComponentKind, "project":
		default:
			continue
		}
		in.Includes = append(in.Includes, externalInclude{
			Kind: inc.Plumber.Kind, Source: source, Address: address, Ref: inc.Ref, Version: versionOf(inc), Integrity: inc.Integrity, DotSegment: dotSegment(address),
			File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line,
		})
	}
	return in
}

func forbiddenPatterns(doc *document.Document, cfg configci.ForbiddenVersions) []string {
	out := append([]string{}, cfg.ForbiddenVersions...)
	if cfg.DefaultBranchIsForbiddenVersion && doc.Project != nil && doc.Project.DefaultBranch != "" {
		out = append(out, doc.Project.DefaultBranch)
	}
	return out
}

func withoutSecrets(address string) string {
	scheme, rest, found := strings.Cut(address, "://")
	if !found {
		scheme, rest = "", address
	} else {
		scheme += "://"
	}
	if end := strings.IndexAny(rest, "?#"); end >= 0 {
		rest = rest[:end]
	}
	host, path, slash := strings.Cut(rest, "/")
	host = host[strings.LastIndex(host, "@")+1:]
	if slash {
		host += "/"
	}
	return scheme + host + path
}
