package pipeline

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type hardcodedJobsInput struct {
	Jobs []originJob `json:"jobs"`
}

func HardcodedJobs(cfg configgitlab.HardcodedJobs) check.Check {
	return check.New("hardcoded_jobs", "gitlab.pipeline.hardcoded_jobs", cfg, func(doc *document.Document) (any, error) {
		return hardcodedJobsOf(doc), nil
	}).Reads(need.Pipeline)
}

func hardcodedJobsOf(doc *document.Document) hardcodedJobsInput {
	in := hardcodedJobsInput{Jobs: []originJob{}}
	for _, job := range doc.CI.Jobs {
		in.Jobs = append(in.Jobs, originOf(job))
	}
	return in
}
