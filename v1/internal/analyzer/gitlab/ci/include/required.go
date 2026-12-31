package include

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type requiredInput struct {
	File     string               `json:"file"`
	Includes []requiredInclude    `json:"includes"`
	Jobs     []document.JobOrigin `json:"jobs"`
	Config   requiredSettings     `json:"config"`
}

type requiredInclude struct {
	Location string   `json:"location"`
	Names    []string `json:"names"`
}

type requiredSettings struct {
	RequiredGroups [][]string `json:"required_groups"`
}

func requiredOf(doc *document.Document, components bool, req setting.Required) requiredInput {
	in := requiredInput{
		File:     doc.CI.Plumber.Path,
		Includes: []requiredInclude{},
		Jobs:     []document.JobOrigin{},
		Config:   requiredSettings{RequiredGroups: req.Resolved()},
	}
	for _, inc := range doc.CI.Includes {
		if (inc.Plumber.Kind == "component") != components {
			continue
		}
		in.Includes = append(in.Includes, requiredInclude{Location: inc.Location, Names: inc.Plumber.Names})
	}
	for _, job := range slices.Concat(doc.CI.Jobs, doc.CI.Plumber.HiddenJobs) {
		if job.Plumber.Include != "" {
			in.Jobs = append(in.Jobs, document.JobOriginOf(job))
		}
	}
	return in
}
