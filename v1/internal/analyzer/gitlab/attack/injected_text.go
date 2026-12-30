package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

var scriptChecks = []string{"ci.script.unsafe_variable_expansion"}

type injectedTextInput struct {
	Jobs      []injectedJob            `json:"jobs"`
	Workflow  []rule                   `json:"workflow"`
	Variables []model.SettingsVariable `json:"variables"`
}

type injectedJob struct {
	job

	Link link `json:"link"`
}

func injectedText(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := injectedTextInput{Jobs: injectedJobs(doc, findings), Variables: doc.Variables}
	if len(in.Jobs) == 0 || len(in.Variables) == 0 {
		return nil, nil
	}
	in.Workflow = rules(doc.CI.Workflow.Rules)
	return policy.Paths(ctx, "gitlab.attack.injected_text", in)
}

func injectedJobs(doc *document.Document, findings []finding.Finding) []injectedJob {
	jobs := map[string]model.Job{}
	for _, job := range doc.CI.Jobs {
		jobs[job.Name] = job
	}
	var out []injectedJob
	for _, f := range findings {
		if !f.Links(scriptChecks) {
			continue
		}
		out = append(out, injectedJob{job: jobOf(jobs[f.Job]), Link: link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs}})
	}
	return out
}
