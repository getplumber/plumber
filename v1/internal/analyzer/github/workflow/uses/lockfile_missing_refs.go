package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type lockfileInput struct {
	References []document.Reference         `json:"references"`
	Lockfile   *model.Lockfile              `json:"lockfile,omitempty"`
	Callers    map[string][]document.Caller `json:"callers"`
}

func LockfileMissingRefs(cfg configworkflow.LockfileMissingRefs) check.Check {
	return check.New("lockfile_missing_refs", "github.workflow.uses.lockfile_missing_refs", cfg, func(doc *document.Document) (any, error) {
		return lockfileInput{References: doc.References(), Lockfile: doc.Lockfile, Callers: doc.Callers()}, nil
	}).WithNeeds(need.Workflows, need.Imports, need.Lockfile)
}
