package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func RequiredTemplates(cfg configgitlab.RequiredTemplates) check.Check {
	return check.New("required_templates", "gitlab.pipeline.required_templates", cfg, func(doc *document.Document) (any, error) {
		return requiredOf(doc, false, cfg.Required, cfg.RequiredGroups), nil
	}).Reads(need.Pipeline)
}
