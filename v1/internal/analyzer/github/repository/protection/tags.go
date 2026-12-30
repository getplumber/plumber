package protection

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/refpattern"
	"github.com/getplumber/plumber/v1/internal/check"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
)

type tagsInput struct {
	Patterns []string                       `json:"patterns"`
	Tags     []string                       `json:"tags"`
	Rulesets []tagRuleset                   `json:"rulesets"`
	Triggers []model.On                     `json:"triggers"`
	Config   configrepository.ProtectedTags `json:"config"`
}

type tagRuleset struct {
	Enforcement string                 `json:"enforcement"`
	Rules       []model.RepositoryRule `json:"rules"`
	Names       []string               `json:"names"`
	Include     []string               `json:"include"`
	Exclude     []string               `json:"exclude"`
}

func Tags(cfg configrepository.ProtectedTags) check.Check {
	return check.New("tags", "github.repository.protection.tags", cfg, func(doc *document.Document) (any, error) {
		return tagsOf(doc, cfg), nil
	}).WithNeeds(need.Workflows, need.Rulesets, need.Tags)
}

func tagsOf(doc *document.Document, cfg configrepository.ProtectedTags) tagsInput {
	in := tagsInput{
		Patterns: refpattern.TagPatterns(cfg.NamePatterns), Tags: append([]string{}, doc.Tags...),
		Rulesets: []tagRuleset{}, Triggers: []model.On{}, Config: cfg,
	}
	for _, r := range doc.Rulesets {
		names := cmp.Or(r.Conditions.RefName, &model.NameCondition{})
		in.Rulesets = append(in.Rulesets, tagRuleset{
			Enforcement: r.Enforcement, Rules: append([]model.RepositoryRule{}, r.Rules...),
			Names: refpattern.TagPatterns(names.Include), Include: tagGlobs(names.Include), Exclude: tagGlobs(names.Exclude),
		})
	}
	for _, w := range doc.Workflows {
		in.Triggers = append(in.Triggers, w.On)
	}
	return in
}

func tagGlobs(patterns []string) []string {
	out := refpattern.TagPatterns(patterns)
	for i, p := range out {
		out[i] = tagGlob(p)
	}
	return out
}

func tagGlob(pattern string) string {
	if pattern == "~ALL" || pattern == "**/*" {
		return "**"
	}
	parts := strings.Split(strings.NewReplacer("{", `\{`, "}", `\}`).Replace(pattern), "/")
	last := len(parts) - 1
	var glob strings.Builder
	for _, part := range parts[:last] {
		if part == "**" {
			glob.WriteString("{**/,}")
		} else {
			glob.WriteString(part + "/")
		}
	}
	return glob.String() + parts[last]
}
