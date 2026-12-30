// Package variables prepares what the checks of gitlab.project.variables decide on.
package variables

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type variablesInput struct {
	Variables []model.SettingsVariable `json:"variables"`
}

func variablesOf(doc *document.Document) variablesInput {
	return variablesInput{Variables: doc.Variables}
}
