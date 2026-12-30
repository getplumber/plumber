package runner

import (
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/glob"
)

type CapabilityRule struct {
	Name        string           `json:"name"`
	Recognizers []RecognizerRule `json:"recognizers"`
}

type RecognizerRule struct {
	Tool        string        `json:"tool"`
	Images      []GlobPattern `json:"images,omitempty"`
	Templates   []GlobPattern `json:"gitlab_include_template,omitempty"`
	Components  []GlobPattern `json:"gitlab_include_component,omitempty"`
	Projects    []GlobPattern `json:"gitlab_include_project,omitempty"`
	Reports     []GlobPattern `json:"gitlab_report_types,omitempty"`
	Keywords    []GlobPattern `json:"gitlab_keywords,omitempty"`
	Actions     []GlobPattern `json:"github_actions,omitempty"`
	Permissions []GlobPattern `json:"github_permissions,omitempty"`
	Expressions []GlobPattern `json:"github_expressions,omitempty"`
	Commands    []GlobPattern `json:"commands,omitempty"`
}

type GlobPattern struct {
	Source string `json:"source"`
	Regex  string `json:"regex,omitempty"`
}

func capabilityRules(capabilities []config.Capability) []CapabilityRule {
	out := []CapabilityRule{}
	for _, c := range capabilities {
		rule := CapabilityRule{Name: c.Name, Recognizers: []RecognizerRule{}}
		for _, r := range c.Recognizers {
			rule.Recognizers = append(rule.Recognizers, RecognizerRule{
				Tool:        r.Tool,
				Images:      globPatterns(r.Images),
				Templates:   globPatterns(r.GitlabIncludeTemplate),
				Components:  globPatterns(r.GitlabIncludeComponent),
				Projects:    globPatterns(r.GitlabIncludeProject),
				Reports:     globPatterns(r.GitlabReportTypes),
				Keywords:    globPatterns(r.GitlabKeywords),
				Actions:     ignoringCase(globPatterns(r.GithubActions)),
				Permissions: globPatterns(r.GithubPermissions),
				Expressions: ignoringCase(globPatterns(r.GithubExpressions)),
				Commands:    globPatterns(r.Commands),
			})
		}
		out = append(out, rule)
	}
	return out
}

func globPatterns(globs []string) []GlobPattern {
	var out []GlobPattern
	for _, pattern := range globs {
		expr, _ := glob.Regexp(pattern) //nolint:errcheck // internal/config refuses a pattern that isn't a glob, and the policy leaves out one without a regex
		out = append(out, GlobPattern{Source: pattern, Regex: expr})
	}
	return out
}

func ignoringCase(patterns []GlobPattern) []GlobPattern {
	for i, p := range patterns {
		if p.Regex != "" {
			patterns[i].Regex = "(?i)" + p.Regex
		}
	}
	return patterns
}
