package attack

import (
	"context"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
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
	Link        link                  `json:"link"`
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
	return policy.Paths(ctx, "github.attack.dependency", dependencyInput{Owner: owner, Jobs: jobs, Categories: doc.Facts.Categories})
}

func dependentJobs(doc *document.Document, findings []finding.Finding) []dependentJob {
	var out []dependentJob
	for _, at := range placed(slices.Concat(doc.Hosts(), doc.CallHosts()), findings, dependencyChecks) {
		host := at.host
		conditions := host.Conditions
		if c := host.Job.Container; c == nil || c.Plumber.Line != at.finding.Line {
			conditions = slices.Concat(conditions, at.place.ConditionsAt(at.finding.Line))
		}
		out = append(out, dependentJob{
			Link: linkOf(at.finding), Check: at.finding.Check, Advisories: append([]string{}, at.finding.Advisories...), Missing: at.finding.Missing,
			Name: host.Job.ID, State: stranger.StateOf(doc, host.Started),
			Never: slices.ContainsFunc(conditions, func(text string) bool {
				return expression.Excludes(text, nil)
			}),
			Runners: host.Job.RunsOn.Runners(), Container: host.Job.Container != nil,
			Secrets:     append([]document.Secret{}, host.Secrets...),
			Permissions: append([]document.Permission{}, host.Permissions...),
		})
	}
	return out
}
