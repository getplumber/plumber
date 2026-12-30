package include

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type versionedInclude struct {
	Source  string `json:"source"`
	Project string `json:"project"`
	Version string `json:"version"`
	Latest  string `json:"latest"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

func versionedOf(doc *document.Document) []versionedInclude {
	out := []versionedInclude{}
	known := predefined(doc.Project)
	for _, inc := range doc.CI.Includes {
		version := inc.Ref
		if _, v, ok := model.PinnedVersion(inc.Ref); inc.Plumber.Kind == "project" && ok {
			version = v
		}
		if version == "" {
			continue
		}
		out = append(out, versionedInclude{
			Source: inc.Source(), Project: projectOf(inc, known), Version: version, Latest: inc.Plumber.Latest,
			File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line,
		})
	}
	return out
}

func projectOf(inc model.Included, known map[string]string) string {
	if inc.Plumber.Kind == model.ComponentKind {
		return strings.ToLower(expand(inc.Source(), known))
	}
	if inc.Project == "" {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(known[document.HostVariable]+"/"+expand(inc.Project, known), "/"))
}
