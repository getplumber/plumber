package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

type collidingRefsInput struct {
	References []document.Reference         `json:"references"`
	Revisions  map[string]document.Revision `json:"revisions"`
	Lockfile   *model.Lockfile              `json:"lockfile,omitempty"`
	Callers    map[string][]document.Caller `json:"callers"`
}

func CollidingRefs(cfg configgithub.CollidingRefs) check.Check {
	return check.New("colliding_refs", "github.pipeline.colliding_refs", cfg, func(doc *document.Document) (any, error) {
		return collidingRefsInput{
			References: doc.References(), Revisions: doc.Facts.Revisions, Lockfile: doc.Lockfile, Callers: doc.Callers(),
		}, nil
	}).Reads(need.Workflows, need.Imports, need.Revisions, check.Optional(need.Lockfile))
}
