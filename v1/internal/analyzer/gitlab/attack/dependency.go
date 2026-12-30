package attack

import (
	"context"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

var (
	jobDependencyChecks = []string{"ci.image.forbidden_tags", "ci.script.unverified_scripts"}
	includeChecks       = []string{"ci.include.forbidden_versions", "ci.include.pinned"}
)

type dependencyInput struct {
	Host      string                   `json:"host"`
	Registry  string                   `json:"registry"`
	Group     string                   `json:"group"`
	Jobs      []dependentJob           `json:"jobs"`
	Includes  []attack.Link            `json:"includes"`
	Workflow  []rule                   `json:"workflow"`
	Variables []model.SettingsVariable `json:"variables"`
}

type dependentJob struct {
	job

	Link  attack.Link `json:"link"`
	Check string      `json:"check"`
}

func dependency(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := dependencyInput{Jobs: []dependentJob{}, Includes: []attack.Link{}, Variables: doc.Variables}
	jobs := jobsByName(doc)
	for _, f := range findings {
		switch {
		case f.HasRefsFrom(jobDependencyChecks):
			in.Jobs = append(in.Jobs, dependentJob{job: jobOf(jobs[f.Job]), Link: attack.LinkOf(f), Check: f.Check})
		case f.HasRefsFrom(includeChecks):
			in.Includes = append(in.Includes, attack.LinkOf(f))
		}
	}
	if len(in.Jobs)+len(in.Includes) == 0 || len(in.Variables) == 0 {
		return nil, nil
	}
	if p := doc.Project; p != nil {
		in.Host, in.Registry, in.Group = strings.ToLower(p.Host), strings.ToLower(p.RegistryHost), p.Group()
	}
	in.Workflow = rules(doc.CI.Workflow.Rules)
	return policy.Paths(ctx, "gitlab.attack.dependency", in)
}
