package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type collidingRefsInput struct {
	References []document.Reference         `json:"references"`
	Revisions  map[string]document.Revision `json:"revisions"`
	Lockfile   *model.Lockfile              `json:"lockfile,omitempty"`
	Callers    map[string][]document.Caller `json:"callers"`
}

func CollidingRefs(cfg configworkflow.CollidingRefs) check.Check {
	return check.New("colliding_refs", "github.workflow.uses.colliding_refs", cfg, func(doc *document.Document) (any, error) {
		return collidingRefsInput{
			References: doc.References(), Revisions: doc.ImportData.Revisions, Lockfile: doc.Lockfile, Callers: doc.Callers(),
		}, nil
	}).WithNeeds(need.Workflows, need.Imports, need.Revisions, check.Optional(need.Lockfile))
}
