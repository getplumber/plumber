package functions

import (
	"strings"
)

type Function struct {
	Ref  string `json:"ref"`
	Job  string `json:"job"`
	File string `json:"file"`
	Line int    `json:"line"`
}

type Project struct {
	Path         string
	Host         string
	RegistryHost string
}

type AuthorizedSourcesSettings struct {
	TrustedFunctions        []string `json:"trusted_functions"`
	TrustSameGroupFunctions bool     `json:"trust_same_group_functions"`
}

type authorizedSourcesInput struct {
	Functions []sourcedFunction         `json:"functions"`
	Project   projectGroup              `json:"project"`
	Config    AuthorizedSourcesSettings `json:"config"`
}

type sourcedFunction struct {
	Function

	Canonical  string `json:"canonical"`
	Variable   bool   `json:"variable"`
	DotSegment bool   `json:"dot_segment"`
}

type projectGroup struct {
	Group string   `json:"group"`
	Hosts []string `json:"hosts"`
}

func AuthorizedSourcesInput(fns []Function, p *Project, s AuthorizedSourcesSettings) any {
	in := authorizedSourcesInput{
		Functions: []sourcedFunction{},
		Project:   group(p),
		Config: AuthorizedSourcesSettings{
			TrustedFunctions:        []string{},
			TrustSameGroupFunctions: s.TrustSameGroupFunctions,
		},
	}
	for _, fn := range fns {
		canonical := strings.ToLower(fn.Ref)
		in.Functions = append(in.Functions, sourcedFunction{
			Function:   fn,
			Canonical:  canonical,
			Variable:   strings.Contains(canonical, "$"),
			DotSegment: dotSegment(canonical),
		})
	}
	for _, pattern := range s.TrustedFunctions {
		in.Config.TrustedFunctions = append(in.Config.TrustedFunctions, strings.ToLower(pattern))
	}
	return in
}

func group(p *Project) projectGroup {
	out := projectGroup{Hosts: []string{}}
	if p == nil {
		return out
	}
	first, _, _ := strings.Cut(p.Path, "/")
	out.Group = strings.ToLower(first)
	for _, host := range []string{p.Host, p.RegistryHost} {
		if host != "" {
			out.Hosts = append(out.Hosts, strings.ToLower(host))
		}
	}
	return out
}

func dotSegment(ref string) bool {
	if strings.Contains(ref, "%2e") {
		return true
	}
	for segment := range strings.SplitSeq(ref, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}
