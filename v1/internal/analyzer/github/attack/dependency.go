package attack

import (
	"context"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

var dependencyChecks = []string{
	"workflow.uses.known_cves", "workflow.uses.pinned_by_sha", "workflow.uses.mutable_remote_code",
	"workflow.container.forbidden_tags", "workflow.run.unverified_scripts",
}

type dependencyInput struct {
	Owner      string              `json:"owner"`
	Jobs       []dependentJob      `json:"jobs"`
	Categories map[string][]string `json:"categories"`
}

type dependentJob struct {
	Link        attack.Link           `json:"link"`
	Check       string                `json:"check"`
	Advisories  []string              `json:"advisories"`
	Missing     string                `json:"missing"`
	Name        string                `json:"name"`
	State       string                `json:"state"`
	Never       bool                  `json:"never"`
	Runners     []string              `json:"runners"`
	Container   bool                  `json:"container"`
	Secrets     []document.Secret     `json:"secrets"`
	Permissions []document.Permission `json:"permissions"`
}

func dependency(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	jobs := dependentJobs(doc, findings)
	if len(jobs) == 0 {
		return nil, nil
	}
	owner, _, _ := strings.Cut(doc.RepositoryPath(), "/")
	return policy.Paths(ctx, "github.attack.dependency", dependencyInput{Owner: owner, Jobs: jobs, Categories: doc.ImportData.Categories})
}

func dependentJobs(doc *document.Document, findings []finding.Finding) []dependentJob {
	var out []dependentJob
	for _, at := range placed(slices.Concat(doc.JobRuns(), doc.CallingJobs()), findings, dependencyChecks) {
		run := at.run
		conditions := run.Conditions
		if c := run.Job.Container; c == nil || c.Plumber.Line != at.finding.Line {
			conditions = slices.Concat(conditions, at.place.ConditionsAt(at.finding.Line))
		}
		out = append(out, dependentJob{
			Link: attack.LinkOf(at.finding), Check: at.finding.Check, Advisories: append([]string{}, at.finding.Advisories...), Missing: at.finding.Missing,
			Name: run.Job.ID, State: stranger.StateOf(doc, run.Started),
			Never:   never(conditions),
			Runners: run.Job.RunsOn.Runners(), Container: run.Job.Container != nil,
			Secrets:     append([]document.Secret{}, run.Secrets...),
			Permissions: append([]document.Permission{}, run.Permissions...),
		})
	}
	return out
}
