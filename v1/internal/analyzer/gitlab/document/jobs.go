package document

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

type JobOrigin struct {
	Name      string   `json:"name"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Origin    string   `json:"origin"`
	Include   string   `json:"include"`
	Overrides []string `json:"overrides"`
	InInclude bool     `json:"in_include"`
}

func JobOriginOf(job model.Job) JobOrigin {
	return JobOrigin{
		Name:      job.Name,
		File:      job.Plumber.File,
		Line:      job.Plumber.Line,
		Origin:    job.Plumber.Origin,
		Include:   job.Plumber.Include,
		Overrides: append([]string{}, job.Plumber.Overrides...),
		InInclude: job.Plumber.InInclude,
	}
}
