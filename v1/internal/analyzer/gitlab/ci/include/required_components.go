package include

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

func RequiredComponents(cfg configci.RequiredComponents) check.Check {
	return check.New("required_components", "gitlab.ci.include.required_components", cfg, func(doc *document.Document) (any, error) {
		return requiredOf(doc, true, cfg.Required), nil
	}).WithNeeds(need.Pipeline, need.Includes)
}
