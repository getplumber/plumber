package includes

import (
	"cmp"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type versionedInclude struct {
	Source  string `json:"source"`
	Version string `json:"version"`
	Latest  string `json:"latest"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

func versionedOf(doc *document.Document) []versionedInclude {
	out := []versionedInclude{}
	for _, inc := range doc.CI.Includes {
		version := inc.Ref
		if _, v, ok := model.PinnedVersion(inc.Ref); inc.Plumber.Kind == "project" && ok {
			version = v
		}
		if version == "" {
			continue
		}
		out = append(out, versionedInclude{
			Source: inc.Source(), Version: version, Latest: inc.Plumber.Latest,
			File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line,
		})
	}
	return out
}
