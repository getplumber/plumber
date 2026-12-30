// Package include prepares what the checks of gitlab.ci.include decide on.
package include

import (
	"cmp"
	"path"
	"regexp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

var variable = regexp.MustCompile(`\$\{[a-zA-Z_][a-zA-Z0-9_]*\}|\$[a-zA-Z_][a-zA-Z0-9_]*`)

type componentSourcesInput struct {
	Components []sourcedComponent       `json:"components"`
	Host       string                   `json:"host"`
	Group      string                   `json:"group"`
	Config     componentSourcesSettings `json:"config"`
}

type sourcedComponent struct {
	Source     string `json:"source"`
	Canonical  string `json:"canonical"`
	Variable   bool   `json:"variable"`
	DotSegment bool   `json:"dot_segment"`
	File       string `json:"file"`
	Line       int    `json:"line"`
}

type componentSourcesSettings struct {
	TrustedComponents             []string `json:"trusted_components"`
	TrustSameGroupComponents      bool     `json:"trust_same_group_components"`
	TrustSameInstanceComponents   bool     `json:"trust_same_instance_components"`
	TrustGitLabOfficialComponents bool     `json:"trust_gitlab_official_components"`
}

func AuthorizedComponents(cfg configci.AuthorizedComponents) check.Check {
	ck := check.New("authorized_components", "gitlab.ci.include.authorized_components", cfg, func(doc *document.Document) (any, error) {
		return componentSourcesOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.Project))
	if cfg.TrustSameGroupComponents || cfg.TrustSameInstanceComponents {
		ck = ck.WarnsOffline("the GitLab host and project aren't known without "+document.HostVariable+" and "+document.ProjectVariable+
			", so trust_same_group_components and trust_same_instance_components trust no component", document.HostVariable, document.ProjectVariable)
	}
	return ck
}

func componentSourcesOf(doc *document.Document, cfg configci.AuthorizedComponents) componentSourcesInput {
	known := predefined(doc.Project)
	group, _, _ := strings.Cut(known["CI_PROJECT_PATH"], "/")
	in := componentSourcesInput{
		Components: []sourcedComponent{},
		Host:       known[document.HostVariable],
		Group:      group,
		Config: componentSourcesSettings{
			TrustedComponents:             []string{},
			TrustSameGroupComponents:      cfg.TrustSameGroupComponents,
			TrustSameInstanceComponents:   cfg.TrustSameInstanceComponents,
			TrustGitLabOfficialComponents: cfg.TrustGitLabOfficialComponents,
		},
	}
	for _, inc := range doc.CI.Includes {
		if inc.Plumber.Kind != model.ComponentKind {
			continue
		}
		source := expand(inc.Source(), known)
		canonical := strings.ToLower(source)
		in.Components = append(in.Components, sourcedComponent{
			Source: source, Canonical: canonical, Variable: strings.Contains(canonical, "$"), DotSegment: dotSegment(canonical),
			File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line,
		})
	}
	for _, pattern := range cfg.TrustedComponents {
		in.Config.TrustedComponents = append(in.Config.TrustedComponents, strings.ToLower(expand(pattern, known)))
	}
	return in
}

func predefined(p *model.Project) map[string]string {
	known := map[string]string{}
	if p == nil {
		return known
	}
	if host := strings.ToLower(p.Host); host != "" {
		for _, name := range []string{document.HostVariable, "CI_SERVER_HOST", "CI_SERVER_URL"} {
			known[name] = host
		}
	}
	if project := strings.ToLower(p.Path); project != "" {
		root, _, _ := strings.Cut(project, "/")
		known[document.ProjectVariable], known["CI_PROJECT_NAMESPACE"], known["CI_PROJECT_ROOT_NAMESPACE"] = project, path.Dir(project), root
	}
	return known
}

func expand(s string, known map[string]string) string {
	return variable.ReplaceAllStringFunc(s, func(ref string) string {
		name := strings.Trim(ref, "${}")
		if v, ok := known[name]; ok {
			return v
		}
		return "$" + name
	})
}

func dotSegment(source string) bool {
	for _, encoded := range []string{"%2e", "%2f", "%5c", `\`} {
		if strings.Contains(source, encoded) {
			return true
		}
	}
	for segment := range strings.SplitSeq(source, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}
