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
		File:      job.File,
		Line:      job.Line,
		Origin:    job.Origin,
		Include:   job.Include,
		Overrides: append([]string{}, job.Overrides...),
		InInclude: job.InInclude,
	}
}
