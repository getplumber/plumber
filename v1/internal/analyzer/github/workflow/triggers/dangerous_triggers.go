package triggers

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type dangerousTriggersInput struct {
	Checkouts []checkout `json:"checkouts"`
}

func DangerousTriggers(cfg configworkflow.DangerousTriggers) check.Check {
	return check.New("dangerous_triggers", "github.workflow.triggers.dangerous_triggers", cfg, func(doc *document.Document) (any, error) {
		return dangerousTriggersInput{Checkouts: checkoutsOf(doc)}, nil
	}).WithNeeds(need.WithPaths(need.Workflows, need.Imports)...)
}
