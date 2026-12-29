package attack

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

const miseLocked = "MISE_LOCKED"

type installedToolInput struct {
	Host      string                   `json:"host"`
	Group     string                   `json:"group"`
	Tools     []toolLink               `json:"tools"`
	Jobs      []installingJob          `json:"jobs"`
	Workflow  []rule                   `json:"workflow"`
	Variables []model.SettingsVariable `json:"variables"`
}

type toolLink struct {
	Link     link              `json:"link"`
	Installs []finding.Install `json:"installs"`
}

type installingJob struct {
	job

	Tags     []string      `json:"tags"`
	Locked   string        `json:"locked"`
	Commands []lineCommand `json:"commands"`
}

type lineCommand struct {
	capability.Command

	File string `json:"file"`
	Line int    `json:"line"`
}

func installedTool(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := installedToolInput{Variables: doc.Variables}
	for _, f := range findings {
		if len(f.Installs) > 0 {
			in.Tools = append(in.Tools, toolLink{Link: linkOf(f), Installs: f.Installs})
		}
	}
	if len(in.Tools) == 0 || len(in.Variables) == 0 {
		return nil, nil
	}
	if p := doc.Project; p != nil {
		group, _, _ := strings.Cut(strings.ToLower(p.Path), "/")
		in.Host, in.Group = strings.ToLower(p.Host), group
	}
	in.Jobs, in.Workflow = installingJobs(doc.CI), rules(doc.CI.Workflow.Rules)
	return policy.Paths(ctx, "gitlab.attack.installed_tool", in)
}

func installingJobs(ci *model.Config) []installingJob {
	out := []installingJob{}
	for _, j := range ci.Jobs {
		value := func(name string) string { return cmp.Or(j.Variables[name].Value, ci.Variables[name].Value) }
		uses := slices.ContainsFunc(j.Plumber.Scripts, func(s model.Script) bool { return strings.Contains(s.Text, "mise") })
		if !uses || slices.Contains([]string{"none", "empty"}, value("GIT_STRATEGY")) {
			continue
		}
		tags := []string{}
		for _, t := range j.Tags {
			tags = append(tags, t.Value)
		}
		out = append(out, installingJob{
			job: jobOf(j), Tags: tags, Commands: lineCommands(j.Plumber.Scripts),
			Locked: value(miseLocked),
		})
	}
	return out
}

func lineCommands(scripts []model.Script) []lineCommand {
	out := []lineCommand{}
	var shell capability.Shell
	for _, s := range scripts {
		if s.NewShell {
			shell = capability.Shell{}
		}
		var commands []capability.Command
		commands, shell, _ = capability.Commands(s.Text, shell)
		for _, c := range commands {
			out = append(out, lineCommand{Command: c, File: s.File, Line: s.Line})
		}
	}
	return out
}
