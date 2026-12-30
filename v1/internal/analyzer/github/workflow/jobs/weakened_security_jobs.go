// Package jobs prepares what the checks of github.workflow.jobs decide on.
package jobs

import (
	"path"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type weakenedJobsInput struct {
	Jobs   []failingJob         `json:"jobs"`
	Config weakenedJobsSettings `json:"config"`
}

type failingJob struct {
	File            string `json:"file"`
	Line            int    `json:"line"`
	ID              string `json:"id"`
	Workflow        string `json:"workflow"`
	ContinueOnError string `json:"continue_on_error"`
}

type weakenedJobsSettings struct {
	SecurityJobPatterns     []string `json:"security_job_patterns"`
	AllowFailureMustBeFalse bool     `json:"allow_failure_must_be_false"`
}

func WeakenedSecurityJobs(cfg configworkflow.WeakenedSecurityJobs) check.Check {
	return check.New("weakened_security_jobs", "github.workflow.jobs.weakened_security_jobs", cfg, func(doc *document.Document) (any, error) {
		return weakenedJobsInput{Jobs: failingJobs(doc), Config: weakenedJobsSettings{
			SecurityJobPatterns:     append([]string{}, cfg.SecurityJobPatterns...),
			AllowFailureMustBeFalse: cfg.AllowFailureMustBeFalse.Enabled,
		}}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func failingJobs(doc *document.Document) []failingJob {
	out := []failingJob{}
	text := document.Budget{}
	for _, w := range doc.AllWorkflows() {
		file := strings.TrimSuffix(path.Base(w.Plumber.Path), path.Ext(w.Plumber.Path))
		for _, job := range w.Jobs {
			if job.ContinueOnError.Value == "" || !text.Spend(w.Plumber.Path, job.ID, job.ContinueOnError.Value) {
				continue
			}
			out = append(out, failingJob{
				File: w.Plumber.Path, Line: job.ContinueOnError.Line, ID: job.ID,
				Workflow: file, ContinueOnError: job.ContinueOnError.Value,
			})
		}
	}
	text.Report(doc, "the jobs that may fail")
	return out
}
