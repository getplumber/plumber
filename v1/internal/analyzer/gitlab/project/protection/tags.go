package protection

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/refpattern"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type tagsInput struct {
	Patterns []string                    `json:"patterns"`
	Tags     []string                    `json:"tags"`
	Rules    []model.TagRule             `json:"rules"`
	Jobs     []tagJob                    `json:"jobs"`
	Config   configproject.ProtectedTags `json:"config"`
}

type tagJob struct {
	Only  []string     `json:"only"`
	Rules []model.Rule `json:"rules"`
}

func Tags(cfg configproject.ProtectedTags) check.Check {
	needs := []check.Need{need.ProtectedTags, need.Tags}
	if len(refpattern.TagPatterns(cfg.NamePatterns)) == 0 {
		needs = append(needs, check.Optional(need.Pipeline))
	}
	return check.New("tags", "gitlab.project.protection.tags", cfg, func(doc *document.Document) (any, error) {
		return tagsOf(doc, cfg), nil
	}).WithNeeds(needs...)
}

func tagsOf(doc *document.Document, cfg configproject.ProtectedTags) tagsInput {
	in := tagsInput{
		Patterns: refpattern.TagPatterns(cfg.NamePatterns),
		Tags:     append([]string{}, doc.Tags...),
		Rules:    append([]model.TagRule{}, doc.TagRules...),
		Jobs:     []tagJob{},
		Config:   cfg,
	}
	for _, j := range doc.CI.Jobs {
		if len(j.Only) > 0 || len(j.Rules) > 0 {
			in.Jobs = append(in.Jobs, tagJob{Only: j.Only, Rules: j.Rules})
		}
	}
	return in
}
