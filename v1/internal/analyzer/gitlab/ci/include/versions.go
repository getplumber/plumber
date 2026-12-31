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
	Older   bool   `json:"older"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

func versionedOf(doc *document.Document) []versionedInclude {
	out := []versionedInclude{}
	known := knownVariables(doc.Project)
	for _, inc := range doc.CI.Includes {
		version := versionOf(inc)
		if version == "" {
			continue
		}
		out = append(out, versionedInclude{
			Source: inc.Address(), Project: projectOf(inc, known), Version: version, Latest: inc.Plumber.Latest, Older: inc.Plumber.Latest != "" && model.OlderVersion(version, inc.Plumber.Latest),
			File: cmp.Or(inc.Plumber.File, doc.CI.Plumber.Path), Line: inc.Plumber.Line,
		})
	}
	return out
}

func versionOf(inc model.IncludeEntry) string {
	if _, version, ok := model.PinnedVersion(inc.Ref); inc.Plumber.Kind == "project" && ok {
		return version
	}
	return inc.Ref
}

func projectOf(inc model.IncludeEntry, known map[string]string) string {
	if inc.Plumber.Kind == model.ComponentKind {
		return strings.ToLower(expandKnown(inc.Address(), known))
	}
	if inc.Project == "" {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(known[document.HostVariable]+"/"+expandKnown(inc.Project, known), "/"))
}
