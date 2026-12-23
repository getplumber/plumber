package actions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type missingRefsInput struct {
	References []document.Reference         `json:"references"`
	Revisions  map[string]document.Revision `json:"revisions"`
}

func MissingRefs(cfg configgithub.MissingRefs) check.Check {
	return check.New("missing_refs", "github.actions.missing_refs", cfg, func(doc *document.Document) (any, error) {
		return missingRefsInput{References: doc.References(), Revisions: doc.Facts.Revisions}, nil
	}).Reads(need.Workflows, need.Imports, need.Revisions)
}
