package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func RequiredComponents(cfg configgitlab.RequiredComponents) check.Check {
	return check.New("required_components", "gitlab.pipeline.required_components", cfg, func(doc *document.Document) (any, error) {
		return requiredOf(doc, true, cfg.Required, cfg.RequiredGroups), nil
	}).Reads(need.Pipeline)
}
