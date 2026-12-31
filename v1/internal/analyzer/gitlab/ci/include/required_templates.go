package include

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func RequiredTemplates(cfg configci.RequiredTemplates) check.Check {
	return check.New("required_templates", "gitlab.ci.include.required_templates", cfg, func(doc *document.Document) (any, error) {
		return requiredOf(doc, false, cfg.Required), nil
	}).WithNeeds(need.Pipeline, need.Includes)
}
