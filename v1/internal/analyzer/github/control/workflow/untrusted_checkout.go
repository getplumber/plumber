package workflow

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type untrustedCheckoutInput struct {
	Checkouts []checkout `json:"checkouts"`
}

func UntrustedCheckout(cfg configgithub.UntrustedCheckout) check.Check {
	return check.New("untrusted_checkout", "github.workflow.untrusted_checkout", cfg, func(doc *document.Document) (any, error) {
		return untrustedCheckoutInput{Checkouts: checkoutsOf(doc)}, nil
	}).Reads(need.Workflows, need.Imports)
}
