package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

type injectedTextInput struct {
	Jobs      []injectedJob            `json:"jobs"`
	Workflow  []rule                   `json:"workflow"`
	Variables []model.SettingsVariable `json:"variables"`
}

type injectedJob struct {
	Link  link     `json:"link"`
	Name  string   `json:"name"`
	File  string   `json:"file"`
	Line  int      `json:"line"`
	Rules []rule   `json:"rules"`
	Only  []string `json:"only"`
}

type link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

type rule struct {
	model.Rule

	File string `json:"file"`
	Line int    `json:"line"`
}

func InjectedText(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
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
		if len(f.Refs) == 0 {
			continue
		}
		job := jobs[f.Job]
		out = append(out, injectedJob{
			Link: link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs},
			Name: job.Name, File: job.Plumber.File, Line: job.Plumber.Line,
			Rules: rules(job.Rules), Only: append([]string{}, job.Only...),
		})
	}
	return out
}

func rules(from []model.Rule) []rule {
	out := []rule{}
	for _, r := range from {
		out = append(out, rule{Rule: r, File: r.Plumber.File, Line: r.Plumber.Line})
	}
	return out
}
