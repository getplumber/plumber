// Package run prepares what the checks of gitlab.ci.run decide on.
package run

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type functionSourcesSettings struct {
	TrustedFunctions        []string `json:"trusted_functions"`
	TrustSameGroupFunctions bool     `json:"trust_same_group_functions"`
}

type functionSourcesInput struct {
	Functions []sourcedFunction       `json:"functions"`
	Project   projectGroup            `json:"project"`
	Config    functionSourcesSettings `json:"config"`
}

type sourcedFunction struct {
	Ref        string `json:"ref"`
	Job        string `json:"job"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Resolved   bool   `json:"resolved"`
	Canonical  string `json:"canonical"`
	Variable   bool   `json:"variable"`
	DotSegment bool   `json:"dot_segment"`
}

type projectGroup struct {
	Group string   `json:"group"`
	Hosts []string `json:"hosts"`
}

func AuthorizedFunctions(cfg configci.AuthorizedFunctions) check.Check {
	return check.New("authorized_functions", "gitlab.ci.run.authorized_functions", cfg, func(doc *document.Document) (any, error) {
		return functionSourcesOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline, check.Optional(need.Project))
}

func functionSourcesOf(doc *document.Document, cfg configci.AuthorizedFunctions) functionSourcesInput {
	in := functionSourcesInput{
		Functions: []sourcedFunction{},
		Project:   groupOf(doc.Project),
		Config: functionSourcesSettings{
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: cfg.TrustSameGroupFunctions,
		},
	}
	for _, job := range doc.CI.Jobs {
		for _, fn := range job.Plumber.Functions {
			if fn.Kind != model.Remote {
				continue
			}
			canonical := strings.ToLower(fn.Ref)
			in.Functions = append(in.Functions, sourcedFunction{
				Ref: fn.Ref, Job: job.Name, File: fn.File, Line: fn.Line,
				Resolved:   !fn.Unresolved,
				Canonical:  canonical,
				Variable:   strings.Contains(canonical, "$"),
				DotSegment: dotSegment(canonical),
			})
		}
	}
	for _, pattern := range cfg.TrustedFunctions {
		in.Config.TrustedFunctions = append(in.Config.TrustedFunctions, strings.ToLower(pattern))
	}
	return in
}

func groupOf(p *model.Project) projectGroup {
	out := projectGroup{Hosts: []string{}}
	if p == nil {
		return out
	}
	first, _, _ := strings.Cut(p.Path, "/")
	out.Group = strings.ToLower(first)
	for _, host := range []string{p.Host, p.RegistryHost} {
		if host != "" {
			out.Hosts = append(out.Hosts, host)
		}
	}
	return out
}

func dotSegment(ref string) bool {
	if strings.Contains(ref, "%2e") || strings.Contains(ref, "%2f") || strings.Contains(ref, "%5c") || strings.Contains(ref, `\`) {
		return true
	}
	for segment := range strings.SplitSeq(ref, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}
