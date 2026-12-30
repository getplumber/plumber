package variables

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func Protected(cfg configproject.ProtectedVariables) check.Check {
	return check.New("protected", "gitlab.project.variables.protected", cfg, func(doc *document.Document) (any, error) {
		return variablesOf(doc), nil
	}).WithNeeds(need.SettingsVariables, check.Optional(need.Pipeline))
}
