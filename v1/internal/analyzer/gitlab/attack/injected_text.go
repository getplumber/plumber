package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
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

	Link attack.Link `json:"link"`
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
	jobs := jobsByName(doc)
	var out []injectedJob
	for _, f := range findings {
		if !f.HasRefsFrom(scriptChecks) {
			continue
		}
		out = append(out, injectedJob{job: jobOf(jobs[f.Job]), Link: attack.LinkOf(f)})
	}
	return out
}
