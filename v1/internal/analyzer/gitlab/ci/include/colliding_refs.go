package include

import (
	"cmp"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type collidingRefsInput struct {
	Includes []pinnedInclude `json:"includes"`
}

type pinnedInclude struct {
	Location string `json:"location"`
	Ref      string `json:"ref"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Branch   bool   `json:"branch"`
	Tag      bool   `json:"tag"`
}

func CollidingRefs(cfg configci.CollidingRefs) check.Check {
	return check.New("colliding_refs", "gitlab.ci.include.colliding_refs", cfg, func(doc *document.Document) (any, error) {
		return collidingRefsOf(doc), nil
	}).WithNeeds(need.Pipeline, need.IncludeRefs)
}

func collidingRefsOf(doc *document.Document) collidingRefsInput {
	in := collidingRefsInput{Includes: []pinnedInclude{}}
	for _, inc := range doc.CI.Includes {
		if inc.Ref == "" {
			continue
		}
		in.Includes = append(in.Includes, pinnedInclude{
			Location: inc.Location, Ref: inc.Ref, File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line, Branch: inc.Plumber.Branch, Tag: inc.Plumber.Tag,
		})
	}
	return in
}
