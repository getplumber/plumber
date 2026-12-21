package pipeline

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/pattern"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

const (
	defaultCapability = "secrets_access"
	maxCombinations   = 64
)

var tagVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)

type authorizedRunnersInput struct {
	Host    string                    `json:"host"`
	Jobs    []runnerJob               `json:"jobs"`
	Scripts map[string][]string       `json:"scripts"`
	Config  authorizedRunnersSettings `json:"config"`
}

type runnerJob struct {
	Name       string          `json:"name"`
	File       string          `json:"file"`
	Line       int             `json:"line"`
	Trigger    bool            `json:"trigger"`
	Requests   []runnerRequest `json:"requests"`
	Images     []string        `json:"images"`
	Templates  []string        `json:"gitlab_include_template"`
	Components []string        `json:"gitlab_include_component"`
	Projects   []string        `json:"gitlab_include_project"`
	Reports    []string        `json:"gitlab_report_types"`
	Keywords   []string        `json:"gitlab_keywords"`
	Commands   []string        `json:"commands"`
	Scripts    []string        `json:"scripts"`
}

type runnerRequest struct {
	Tags   []runnerTag       `json:"tags"`
	Matrix map[string]string `json:"matrix"`
}

type runnerTag struct {
	Text     string   `json:"text"`
	Variable bool     `json:"variable"`
	Values   []string `json:"values"`
	Prefix   string   `json:"prefix"`
	Suffix   string   `json:"suffix"`
}

type authorizedRunnersSettings struct {
	AppliesTo         runnerScope        `json:"applies_to"`
	AuthorizedRunners []authorizedRunner `json:"authorized_runners"`
	ForbiddenLabels   []labelPattern     `json:"forbidden_labels"`
	ForbidHosted      bool               `json:"forbid_github_or_gitlab_hosted_runners"`
	Capabilities      []capabilityRule   `json:"capabilities"`
}

type runnerScope struct {
	Capabilities []string `json:"capabilities"`
	AllJobs      bool     `json:"all_jobs"`
}

type authorizedRunner struct {
	Labels []labelPattern `json:"labels"`
}

type globPattern struct {
	Source string `json:"source"`
	Regex  string `json:"regex,omitempty"`
}

type labelPattern struct {
	globPattern

	Prefix   string `json:"prefix"`
	Suffix   string `json:"suffix"`
	Literal  bool   `json:"literal"`
	Variable bool   `json:"variable"`
}

type capabilityRule struct {
	Name        string           `json:"name"`
	Recognizers []recognizerRule `json:"recognizers"`
}

type recognizerRule struct {
	Tool       string        `json:"tool"`
	Images     []globPattern `json:"images"`
	Templates  []globPattern `json:"gitlab_include_template"`
	Components []globPattern `json:"gitlab_include_component"`
	Projects   []globPattern `json:"gitlab_include_project"`
	Reports    []globPattern `json:"gitlab_report_types"`
	Keywords   []globPattern `json:"gitlab_keywords"`
	Commands   []globPattern `json:"commands"`
}

func AuthorizedRunners(cfg configgitlab.AuthorizedRunners, declared []config.Capability) check.Check {
	needs := []check.Need{need.Pipeline}
	if !cfg.AppliesTo.AllJobs {
		needs = append(needs, need.Scripts)
	}
	return check.New("authorized_runners", "gitlab.pipeline.authorized_runners", cfg, func(doc *document.Document) (any, error) {
		return authorizedRunnersOf(doc, cfg, declared), nil
	}).Reads(needs...)
}

func authorizedRunnersOf(doc *document.Document, cfg configgitlab.AuthorizedRunners, declared []config.Capability) authorizedRunnersInput {
	in := authorizedRunnersInput{
		Host:    strings.ToLower(doc.Host),
		Jobs:    []runnerJob{},
		Scripts: doc.Scripts,
		Config:  runnerSettings(cfg, declared),
	}
	if in.Scripts == nil {
		in.Scripts = map[string][]string{}
	}
	for _, job := range doc.CI.Jobs {
		in.Jobs = append(in.Jobs, runnerJobOf(doc.CI, job))
	}
	return in
}

func runnerSettings(cfg configgitlab.AuthorizedRunners, declared []config.Capability) authorizedRunnersSettings {
	s := authorizedRunnersSettings{
		AppliesTo:         runnerScope{Capabilities: append([]string{}, cfg.AppliesTo.Capabilities...), AllJobs: cfg.AppliesTo.AllJobs},
		AuthorizedRunners: []authorizedRunner{},
		ForbiddenLabels:   labelPatterns(cfg.ForbiddenLabels),
		ForbidHosted:      cfg.ForbidGithubOrGitlabHostedRunners,
		Capabilities:      []capabilityRule{},
	}
	if !s.AppliesTo.AllJobs && len(s.AppliesTo.Capabilities) == 0 {
		s.AppliesTo.Capabilities = []string{defaultCapability}
	}
	for _, entry := range cfg.AuthorizedRunners {
		s.AuthorizedRunners = append(s.AuthorizedRunners, authorizedRunner{Labels: labelPatterns(entry.Labels)})
	}
	for _, c := range config.EffectiveCapabilities(declared) {
		s.Capabilities = append(s.Capabilities, capabilityRuleOf(c))
	}
	return s
}

func capabilityRuleOf(c config.Capability) capabilityRule {
	rule := capabilityRule{Name: c.Name, Recognizers: []recognizerRule{}}
	for _, r := range c.Recognizers {
		rule.Recognizers = append(rule.Recognizers, recognizerRule{
			Tool:       r.Tool,
			Images:     globPatterns(r.Images),
			Templates:  globPatterns(r.GitlabIncludeTemplate),
			Components: globPatterns(r.GitlabIncludeComponent),
			Projects:   globPatterns(r.GitlabIncludeProject),
			Reports:    globPatterns(r.GitlabReportTypes),
			Keywords:   globPatterns(r.GitlabKeywords),
			Commands:   globPatterns(r.Commands),
		})
	}
	return rule
}

func globPatterns(globs []string) []globPattern {
	out := []globPattern{}
	for _, glob := range globs {
		out = append(out, globPatternOf(glob))
	}
	return out
}

func globPatternOf(glob string) globPattern {
	expr, err := pattern.Regexp(glob, pattern.EntireString)
	if err == nil {
		_, err = regexp.Compile(expr)
	}
	if err != nil {
		return globPattern{Source: glob}
	}
	return globPattern{Source: glob, Regex: expr}
}

func labelPatterns(globs []string) []labelPattern {
	out := []labelPattern{}
	for _, glob := range globs {
		p := labelPattern{globPattern: globPatternOf(glob), Variable: tagVariable.MatchString(glob)}
		p.Prefix, p.Suffix, p.Literal = literalEnds(glob)
		out = append(out, p)
	}
	return out
}

func literalEnds(glob string) (prefix, suffix string, literal bool) {
	first, last := strings.IndexAny(glob, `*?[\`), strings.LastIndexAny(glob, `*?]\`)
	if first < 0 || last < first {
		return glob, glob, true
	}
	suffix = glob[last+1:]
	if glob[last] == '\\' {
		_, size := utf8.DecodeRuneInString(suffix)
		suffix = suffix[size:]
	}
	return glob[:first], suffix, false
}

func runnerJobOf(ci *model.Config, job model.Job) runnerJob {
	runs := ci.Runs(job.Name)
	out := runnerJob{
		Name: job.Name, File: job.File, Line: job.Line, Trigger: job.Trigger,
		Requests: runnerRequests(runs),
		Images:   []string{}, Templates: []string{}, Components: []string{}, Projects: []string{},
		Reports:  append([]string{}, runs.Reports...),
		Keywords: append([]string{}, runs.Keywords...),
		Commands: []string{}, Scripts: []string{},
	}
	if len(runs.Tags) > 0 {
		out.File, out.Line = runs.Tags[0].File, runs.Tags[0].Line
	}
	for _, s := range job.Scripts {
		out.Commands = append(out.Commands, capability.Lines([]string{s.Text})...)
		out.Scripts = append(out.Scripts, capability.WrapperPaths(s.Text)...)
	}
	img := job.Image
	if img == nil && job.InheritDefaultImage {
		img = ci.Default
	}
	if img != nil {
		out.Images = append(out.Images, capability.ImageKey(img.Ref))
	}
	for _, line := range out.Commands {
		if ref, ok := capability.ContainerRunImage(line); ok {
			out.Images = append(out.Images, capability.ImageKey(ref))
		}
	}
	switch job.Origin {
	case "template":
		out.Templates = append(out.Templates, job.Include)
	case "component":
		location, _, _ := strings.CutLast(job.Include, "@")
		out.Components = append(out.Components, location)
	case "project":
		if runs.Project != "" {
			out.Projects = append(out.Projects, runs.Project)
		}
	}
	return out
}

func runnerRequests(runs model.Runs) []runnerRequest {
	tags := make([]string, len(runs.Tags))
	for i, t := range runs.Tags {
		tags[i] = t.Value
	}
	if combos := combinations(tags, runs.Matrix); combos != nil {
		return combos
	}
	return []runnerRequest{{Tags: runnerTags(tags), Matrix: map[string]string{}}}
}

func combinations(tags []string, matrix []map[string]string) []runnerRequest {
	var out []runnerRequest
	var seen [][]string
	for _, combo := range matrix {
		values, used := expand(tags, combo)
		if slices.ContainsFunc(seen, func(s []string) bool { return slices.Equal(s, values) }) {
			continue
		}
		seen = append(seen, values)
		out = append(out, runnerRequest{Tags: runnerTags(values), Matrix: used})
	}
	if len(out) > maxCombinations || !slices.ContainsFunc(out, func(r runnerRequest) bool { return len(r.Matrix) > 0 }) {
		return nil
	}
	return out
}

func expand(tags []string, combo map[string]string) (values []string, used map[string]string) {
	used = map[string]string{}
	for _, tag := range tags {
		values = append(values, tagVariable.ReplaceAllStringFunc(tag, func(ref string) string {
			m := tagVariable.FindStringSubmatch(ref)
			name := m[1] + m[2] + m[3]
			value, ok := combo[name]
			if !ok {
				return ref
			}
			used[name] = value
			return value
		}))
	}
	return values, used
}

func runnerTags(tags []string) []runnerTag {
	out := []runnerTag{}
	for _, text := range tags {
		tag := runnerTag{Text: text, Values: []string{text}, Prefix: text, Suffix: text}
		if locs := tagVariable.FindAllStringIndex(text, -1); len(locs) > 0 {
			tag.Variable = true
			tag.Values = []string{tagVariable.ReplaceAllLiteralString(text, ""), tagVariable.ReplaceAllLiteralString(text, "\x00\x00")}
			tag.Prefix, tag.Suffix = text[:locs[0][0]], text[locs[len(locs)-1][1]:]
		}
		out = append(out, tag)
	}
	return out
}
