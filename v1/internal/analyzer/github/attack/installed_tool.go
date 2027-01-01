package attack

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/attack"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/internal/shell"
)

type installedToolInput struct {
	Owner string            `json:"owner"`
	Tools []attack.ToolLink `json:"tools"`
	Jobs  []installingJob   `json:"jobs"`
}

type installingJob struct {
	Name        string                `json:"name"`
	State       string                `json:"state"`
	Runners     []string              `json:"runners"`
	Container   bool                  `json:"container"`
	Secrets     []document.Secret     `json:"secrets"`
	Permissions []document.Permission `json:"permissions"`
	Steps       []installingStep      `json:"steps"`
}

type installingStep struct {
	stranger.Step

	WorkingDirectory string `json:"working_directory"`
	Locked           string `json:"locked"`
}

func installedTool(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := installedToolInput{Tools: attack.ToolLinks(findings)}
	if len(in.Tools) == 0 {
		return nil, nil
	}
	in.Jobs = installingJobs(doc)
	in.Owner, _, _ = strings.Cut(doc.RepositoryPath(), "/")
	return policy.Paths(ctx, "github.attack.installed_tool", in)
}

func installingJobs(doc *document.Document) []installingJob {
	out := []installingJob{}
	for _, run := range doc.JobRuns() {
		if never(run.Conditions) {
			continue
		}
		steps := installingSteps(run)
		if len(steps) == 0 {
			continue
		}
		out = append(out, installingJob{
			Name: run.Job.ID, State: stranger.StateOf(doc, run.Started),
			Runners: run.Job.RunsOn.Runners(), Container: run.Job.Container != nil,
			Secrets:     append([]document.Secret{}, run.Secrets...),
			Permissions: append([]document.Permission{}, run.Permissions...),
			Steps:       steps,
		})
	}
	return out
}

func installingSteps(run document.JobRun) []installingStep {
	var out []installingStep
	for _, place := range run.Places {
		if never(place.Conditions) {
			continue
		}
		for i, s := range place.Steps {
			if !aboutMise(s) || never(model.Conditions(s.If)) {
				continue
			}
			step := installingStep{
				Step:   stranger.StepOf(place.Placed(i), nil),
				Locked: cmp.Or(s.Env[attack.MiseLocked].Value, run.Job.Env[attack.MiseLocked].Value, run.Workflow.Env[attack.MiseLocked].Value),
			}
			step.WorkingDirectory = shell.Folder(step.Inputs["working_directory"])
			out = append(out, step)
		}
	}
	return out
}

func aboutMise(s model.Step) bool {
	uses := strings.ToLower(s.Uses)
	return strings.Contains(s.Run.Value, "mise") || strings.Contains(uses, "mise") || strings.HasPrefix(uses, "actions/checkout@")
}

func never(conditions []string) bool {
	return slices.ContainsFunc(conditions, func(text string) bool { return expression.Excludes(text, nil) })
}
