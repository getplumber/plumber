package variables

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func Masked(cfg configproject.MaskedVariables) check.Check {
	return check.New("masked", "gitlab.project.variables.masked", cfg, func(doc *document.Document) (any, error) {
		return variablesOf(doc), nil
	}).WithNeeds(need.SettingsVariables)
}
