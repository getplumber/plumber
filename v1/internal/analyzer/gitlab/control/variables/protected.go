package variables

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func Protected(cfg configgitlab.ProtectedVariables) check.Check {
	return check.New("protected", "gitlab.variables.protected", cfg, func(doc *document.Document) (any, error) {
		return variablesOf(doc), nil
	}).Reads(need.SettingsVariables)
}
