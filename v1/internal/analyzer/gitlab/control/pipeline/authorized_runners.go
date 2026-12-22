package pipeline

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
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
	Resolved   bool            `json:"tags_resolved"`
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
	Values   []string `json:"values,omitempty"`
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
	Regex    string `json:"regex,omitempty"`
	Prefix   string `json:"prefix"`
	Suffix   string `json:"suffix"`
	Literal  bool   `json:"literal"`
	Variable bool   `json:"variable"`
	Github   bool   `json:"github_expression"`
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
	needs := []check.Need{need.Pipeline, check.Optional(need.Project)}
	if !cfg.AppliesTo.AllJobs {
		needs = append(needs, check.Optional(need.Variables), need.Scripts)
	}
	ck := check.New("authorized_runners", "gitlab.pipeline.authorized_runners", cfg, func(doc *document.Document) (any, error) {
		return authorizedRunnersOf(doc, cfg, declared), nil
	}).Reads(needs...)
	if cfg.ForbidGithubOrGitlabHostedRunners {
		ck = ck.WarnsOffline("the GitLab host isn't known without "+document.HostVariable+", so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners", document.HostVariable)
	}
	return ck
}

func authorizedRunnersOf(doc *document.Document, cfg configgitlab.AuthorizedRunners, declared []config.Capability) authorizedRunnersInput {
	in := authorizedRunnersInput{
		Jobs:    []runnerJob{},
		Scripts: doc.Scripts,
		Config:  runnerSettings(cfg, declared),
	}
	if doc.Project != nil {
		in.Host = doc.Project.Host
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
	expr, _ := capability.Regexp(glob) //nolint:errcheck // pkg/config refuses a pattern that isn't a glob, and the policy leaves out one without a regex
	return globPattern{Source: glob, Regex: expr}
}

func labelPatterns(globs []string) []labelPattern {
	out := []labelPattern{}
	for _, glob := range globs {
		p := labelPattern{Regex: globPatternOf(glob).Regex, Variable: tagVariable.MatchString(glob), Github: strings.Contains(glob, "${{")}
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
	out := runnerJob{
		Name: job.Name, File: cmp.Or(job.File, ci.Path), Line: job.Line, Trigger: job.Trigger, Resolved: !job.UnresolvedTags,
		Requests: runnerRequests(job),
		Images:   []string{}, Templates: []string{}, Components: []string{}, Projects: []string{},
		Reports:  append([]string{}, job.Reports...),
		Keywords: append([]string{}, job.Keywords...),
		Commands: []string{}, Scripts: []string{},
	}
	if len(job.Tags) > 0 {
		out.File, out.Line = job.Tags[0].File, job.Tags[0].Line
	}
	if img := ci.JobImage(job); img != nil {
		out.Images = append(out.Images, container.RepositoryKey(img.Ref))
	}
	for _, s := range job.Scripts {
		script := capability.Read(s.Text)
		out.Commands = append(out.Commands, script.Commands...)
		out.Scripts = append(out.Scripts, script.Paths...)
		for _, ref := range script.Images {
			out.Images = append(out.Images, container.RepositoryKey(ref))
		}
	}
	switch job.Origin {
	case "template":
		out.Templates = append(out.Templates, job.Include)
	case "component":
		location, _, _ := strings.CutLast(job.Include, "@")
		out.Components = append(out.Components, location)
	case "project":
		if job.Project != "" {
			out.Projects = append(out.Projects, job.Project)
		}
	}
	return out
}

func runnerRequests(job model.Job) []runnerRequest {
	tags := make([]string, len(job.Tags))
	for i, t := range job.Tags {
		tags[i] = t.Value
	}
	if combos := combinations(tags, job.Matrix); combos != nil {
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
		tag := runnerTag{Text: text, Prefix: text, Suffix: text}
		if locs := tagVariable.FindAllStringIndex(text, -1); len(locs) > 0 {
			tag.Variable = true
			tag.Values = []string{tagVariable.ReplaceAllLiteralString(text, ""), tagVariable.ReplaceAllLiteralString(text, "\x00\x00")}
			tag.Prefix, tag.Suffix = text[:locs[0][0]], text[locs[len(locs)-1][1]:]
		}
		out = append(out, tag)
	}
	return out
}
