package triggers

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type untrustedCheckoutInput struct {
	Checkouts []checkout `json:"checkouts"`
}

func UntrustedCheckout(cfg configworkflow.UntrustedCheckout) check.Check {
	return check.New("untrusted_checkout", "github.workflow.triggers.untrusted_checkout", cfg, func(doc *document.Document) (any, error) {
		return untrustedCheckoutInput{Checkouts: checkoutsOf(doc)}, nil
	}).WithNeeds(need.WithPaths(need.Workflows, need.Imports)...)
}
