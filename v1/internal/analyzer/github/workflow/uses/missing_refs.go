package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type missingRefsInput struct {
	References []document.Reference         `json:"references"`
	Revisions  map[string]document.Revision `json:"revisions"`
}

func MissingRefs(cfg configworkflow.MissingRefs) check.Check {
	return check.New("missing_refs", "github.workflow.uses.missing_refs", cfg, func(doc *document.Document) (any, error) {
		return missingRefsInput{References: doc.References(), Revisions: doc.ImportData.Revisions}, nil
	}).WithNeeds(need.Workflows, need.Imports, need.Revisions)
}
