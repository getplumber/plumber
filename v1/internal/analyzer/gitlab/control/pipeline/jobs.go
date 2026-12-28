package pipeline

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

type originJob struct {
	Name      string   `json:"name"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Origin    string   `json:"origin"`
	Include   string   `json:"include"`
	Overrides []string `json:"overrides"`
	InInclude bool     `json:"in_include"`
}

func originOf(job model.Job) originJob {
	return originJob{
		Name:      job.Name,
		File:      job.Plumber.File,
		Line:      job.Plumber.Line,
		Origin:    job.Plumber.Origin,
		Include:   job.Plumber.Include,
		Overrides: append([]string{}, job.Plumber.Overrides...),
		InInclude: job.Plumber.InInclude,
	}
}
