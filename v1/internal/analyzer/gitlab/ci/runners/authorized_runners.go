// Package runners prepares what the checks of gitlab.ci.runners decide on.
package runners

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/runner"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/shell"
)

var tagVariable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%`)

var tagSyntax = runner.LabelSyntax{Variable: tagVariable, MatrixVariable: tagVariable}

type authorizedRunnersInput struct {
	Host    string                `json:"host"`
	Jobs    []runnerJob           `json:"jobs"`
	Scripts map[string][]string   `json:"scripts"`
	Config  runner.RunnerSettings `json:"config"`
}

type runnerJob struct {
	Name       string                    `json:"name"`
	File       string                    `json:"file"`
	Line       int                       `json:"line"`
	Trigger    bool                      `json:"trigger"`
	Resolved   bool                      `json:"tags_resolved"`
	Requests   []runner.ExpandedSelector `json:"requests"`
	Images     []string                  `json:"images"`
	Templates  []string                  `json:"gitlab_include_template"`
	Components []string                  `json:"gitlab_include_component"`
	Projects   []string                  `json:"gitlab_include_project"`
	Reports    []string                  `json:"gitlab_report_types"`
	Keywords   []string                  `json:"gitlab_keywords"`
	Commands   []string                  `json:"commands"`
	Scripts    []string                  `json:"scripts"`
}

func AuthorizedRunners(cfg setting.AuthorizedRunners, declared []config.Capability) check.Check {
	needs := []check.Need{need.Pipeline, need.Includes, check.Optional(need.Project)}
	if !cfg.AppliesTo.AllJobs {
		needs = append(needs, check.Optional(need.VariableValues), need.Scripts)
	}
	ck := check.New("authorized_runners", "gitlab.ci.runners.authorized_runners", cfg, func(doc *document.Document) (any, error) {
		return authorizedRunnersOf(doc, cfg, declared), nil
	}).WithNeeds(needs...)
	if cfg.ForbidGithubOrGitlabHostedRunners {
		ck = ck.WarnsOffline("the GitLab host isn't known without "+document.HostVariable+", so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners", document.HostVariable)
	}
	return ck
}

func authorizedRunnersOf(doc *document.Document, cfg setting.AuthorizedRunners, declared []config.Capability) authorizedRunnersInput {
	in := authorizedRunnersInput{
		Jobs:    []runnerJob{},
		Scripts: doc.Scripts,
		Config:  tagSyntax.Settings(cfg, declared),
	}
	if doc.Project != nil {
		in.Host = doc.Project.Host
	}
	if in.Scripts == nil {
		in.Scripts = map[string][]string{}
	}
	for _, job := range doc.CI.Jobs {
		in.Jobs = append(in.Jobs, runnerJobOf(doc.CI, job))
	}
	return in
}

func runnerJobOf(ci *model.Config, job model.Job) runnerJob {
	out := runnerJob{
		Name: job.Name, File: cmp.Or(job.Plumber.File, ci.Plumber.Path), Line: job.Plumber.Line, Trigger: job.Plumber.Trigger, Resolved: !job.Plumber.UnresolvedTags,
		Requests: runnerRequests(job),
		Images:   []string{}, Templates: []string{}, Components: []string{}, Projects: []string{},
		Reports:  append([]string{}, job.Plumber.Reports...),
		Keywords: append([]string{}, job.Plumber.Keywords...),
		Commands: []string{}, Scripts: []string{},
	}
	if len(job.Tags) > 0 {
		out.File, out.Line = job.Tags[0].File, job.Tags[0].Line
	}
	if img := ci.JobImage(job); img != nil {
		out.Images = append(out.Images, image.RepositoryKey(img.Name))
	}
	for _, s := range job.Plumber.Scripts {
		script := shell.Read(s.Text)
		out.Commands = append(out.Commands, script.Commands...)
		out.Scripts = append(out.Scripts, script.Paths...)
		for _, ref := range script.Images {
			out.Images = append(out.Images, image.RepositoryKey(ref))
		}
	}
	switch job.Plumber.Origin {
	case "template":
		out.Templates = append(out.Templates, job.Plumber.Include)
	case "component":
		location, _, _ := strings.CutLast(job.Plumber.Include, "@")
		out.Components = append(out.Components, location)
	case "project":
		if job.Plumber.Project != "" {
			out.Projects = append(out.Projects, job.Plumber.Project)
		}
	}
	return out
}

func runnerRequests(job model.Job) []runner.ExpandedSelector {
	tags := make([]string, len(job.Tags))
	for i, t := range job.Tags {
		tags[i] = t.Value
	}
	requests, _ := tagSyntax.Requests(runner.Selector{Labels: tags}, job.Plumber.Matrix, func(...string) bool { return true })
	return requests
}
