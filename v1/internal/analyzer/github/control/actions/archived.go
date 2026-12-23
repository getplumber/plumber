package actions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type archivedInput struct {
	References   []document.Reference        `json:"references"`
	Repositories map[string]model.Repository `json:"repositories"`
}

func Archived(cfg configgithub.Archived) check.Check {
	return check.New("archived", "github.actions.archived", cfg, func(doc *document.Document) (any, error) {
		return archivedInput{References: doc.References(), Repositories: doc.Facts.Repositories}, nil
	}).Reads(need.Workflows, need.Imports, need.Repositories)
}
