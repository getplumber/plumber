// Package jobs prepares what the checks of gitlab.ci.jobs decide on.
package jobs

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type hardcodedJobsInput struct {
	Jobs []document.JobOrigin `json:"jobs"`
}

func HardcodedJobs(cfg configci.HardcodedJobs) check.Check {
	return check.New("hardcoded_jobs", "gitlab.ci.jobs.hardcoded_jobs", cfg, func(doc *document.Document) (any, error) {
		return hardcodedJobsOf(doc), nil
	}).WithNeeds(need.Pipeline, need.Includes)
}

func hardcodedJobsOf(doc *document.Document) hardcodedJobsInput {
	in := hardcodedJobsInput{Jobs: []document.JobOrigin{}}
	for _, job := range doc.CI.Jobs {
		in.Jobs = append(in.Jobs, document.JobOriginOf(job))
	}
	return in
}
