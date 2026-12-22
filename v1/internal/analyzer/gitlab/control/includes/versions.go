package includes

import (
	"cmp"
	"strings"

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
		source, version := inc.Location, inc.Ref
		switch inc.Kind {
		case "component":
			source, _, _ = strings.Cut(inc.Location, "@")
		case "project":
			if _, v, ok := model.PinnedVersion(inc.Ref); ok {
				version = v
			}
		}
		if version == "" {
			continue
		}
		out = append(out, versionedInclude{
			Source: source, Version: version, Latest: inc.Latest,
			File: cmp.Or(inc.File, doc.CI.Path), Line: inc.Line,
		})
	}
	return out
}
