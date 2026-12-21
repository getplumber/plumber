package pipeline

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type requiredInput struct {
	File     string            `json:"file"`
	Includes []requiredInclude `json:"includes"`
	Jobs     []originJob       `json:"jobs"`
	Config   requiredSettings  `json:"config"`
}

type requiredInclude struct {
	Location string   `json:"location"`
	Names    []string `json:"names"`
}

type requiredSettings struct {
	RequiredGroups [][]string `json:"required_groups"`
}

func requiredOf(doc *document.Document, components bool, expr string, groups [][]string) requiredInput {
	in := requiredInput{
		File:     doc.CI.Path,
		Includes: []requiredInclude{},
		Jobs:     []originJob{},
		Config:   requiredSettings{RequiredGroups: requiredGroups(expr, groups)},
	}
	for _, inc := range doc.CI.Includes {
		if (inc.Kind == "component") != components {
			continue
		}
		names := []string{}
		for _, n := range []string{inc.Path, inc.AltPath, inc.Location, inc.TemplatePath} {
			if n != "" && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		in.Includes = append(in.Includes, requiredInclude{Location: inc.Location, Names: names})
	}
	for _, job := range doc.CI.Jobs {
		if job.Include != "" {
			in.Jobs = append(in.Jobs, originOf(job))
		}
	}
	return in
}

func requiredGroups(expr string, groups [][]string) [][]string {
	resolved, err := control.RequiredGroups(expr, groups)
	switch {
	case err != nil:
		return [][]string{{expr}}
	case resolved == nil:
		return [][]string{}
	}
	return resolved
}
