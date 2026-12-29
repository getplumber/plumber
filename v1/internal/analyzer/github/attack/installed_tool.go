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
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

const miseLocked = "MISE_LOCKED"

type installedToolInput struct {
	Owner string          `json:"owner"`
	Tools []toolLink      `json:"tools"`
	Jobs  []installingJob `json:"jobs"`
}

type toolLink struct {
	Link     link              `json:"link"`
	Installs []finding.Install `json:"installs"`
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
	in := installedToolInput{}
	for _, f := range findings {
		if len(f.Installs) > 0 {
			in.Tools = append(in.Tools, toolLink{Link: linkOf(f), Installs: f.Installs})
		}
	}
	if len(in.Tools) == 0 {
		return nil, nil
	}
	in.Jobs = installingJobs(doc)
	in.Owner, _, _ = strings.Cut(doc.RepositoryPath(), "/")
	return policy.Paths(ctx, "github.attack.installed_tool", in)
}

func installingJobs(doc *document.Document) []installingJob {
	out := []installingJob{}
	for _, host := range doc.Hosts() {
		if never(host.Conditions) {
			continue
		}
		steps := installingSteps(host)
		if len(steps) == 0 {
			continue
		}
		out = append(out, installingJob{
			Name: host.Job.ID, State: stranger.StateOf(doc, host.Started),
			Runners: host.Job.RunsOn.Runners(), Container: host.Job.Container != nil,
			Secrets:     append([]document.Secret{}, host.Secrets...),
			Permissions: append([]document.Permission{}, host.Permissions...),
			Steps:       steps,
		})
	}
	return out
}

func installingSteps(host document.Host) []installingStep {
	var out []installingStep
	for _, place := range host.Places {
		if never(place.Conditions) {
			continue
		}
		for _, s := range place.Steps {
			if !aboutMise(s) || never(model.Conditions(s.If)) {
				continue
			}
			step := installingStep{
				Step:   stranger.StepOf(s, place.File, nil),
				Locked: cmp.Or(s.Env[miseLocked].Value, host.Job.Env[miseLocked].Value, host.Workflow.Env[miseLocked].Value),
			}
			step.WorkingDirectory = capability.Folder(step.Inputs["working_directory"])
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
