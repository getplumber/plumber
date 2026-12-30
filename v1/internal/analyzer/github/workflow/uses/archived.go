// Package uses prepares what the checks of github.workflow.uses decide on.
package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type archivedInput struct {
	References   []document.Reference        `json:"references"`
	Repositories map[string]model.Repository `json:"repositories"`
}

func Archived(cfg configworkflow.Archived) check.Check {
	return check.New("archived", "github.workflow.uses.archived", cfg, func(doc *document.Document) (any, error) {
		return archivedInput{References: doc.References(), Repositories: doc.ImportData.Repositories}, nil
	}).WithNeeds(need.Workflows, need.Imports, need.Repositories)
}
