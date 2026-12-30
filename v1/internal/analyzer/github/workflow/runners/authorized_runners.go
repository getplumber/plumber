// Package runners prepares what the checks of github.workflow.runners decide on.
package runners

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/runner"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

var labelSyntax = runner.LabelSyntax{
	Variable:       expression.Pattern(),
	MatrixVariable: model.MatrixVariable(),
	Normalize: func(text string) string {
		return expression.ReplaceAll(text, func(e string) string { return "${{ " + expression.OneLine(expression.Unwrap(e)) + " }}" })
	},
	Split:      keyValues,
	IgnoreCase: true,
	Counters:   []string{"${{ github.run_id }}", "${{ github.run_number }}", "${{ github.run_attempt }}"},
}

type authorizedRunnersInput struct {
	Jobs   []runnerJob           `json:"jobs"`
	Config runner.RunnerSettings `json:"config"`
}

type runnerJob struct {
	subjects

	Name     string                    `json:"name"`
	File     string                    `json:"file"`
	Line     int                       `json:"line"`
	Requests []runner.ExpandedSelector `json:"requests"`
}

func AuthorizedRunners(cfg setting.AuthorizedRunners, declared []config.Capability) check.Check {
	return check.New("authorized_runners", "github.workflow.runners.authorized_runners", cfg, func(doc *document.Document) (any, error) {
		return authorizedRunnersInput{Jobs: runnerJobs(doc, cfg.AppliesTo.AllJobs), Config: labelSyntax.Settings(cfg, declared)}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func runnerJobs(doc *document.Document, allJobs bool) []runnerJob {
	out := []runnerJob{}
	runners := document.Budget{}
	reader := newSubjectReader(doc)
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			selector := runnerSelector(job)
			if len(selector.Labels) == 0 && selector.Group == "" {
				continue
			}
			spend := func(texts ...string) bool { return runners.Spend(w.Plumber.Path, texts...) }
			requests, ok := labelSyntax.Requests(selector, job.RunsOn.Plumber.Combinations, spend)
			if !ok || !spend(job.ID) {
				break
			}
			j := runnerJob{Name: job.ID, File: w.Plumber.Path, Line: runnerLine(*job.RunsOn), Requests: requests}
			if !allJobs {
				j.subjects = reader.of(w, job)
			}
			out = append(out, j)
		}
	}
	runners.Report(doc, "the runners")
	reader.text.Report(doc, "the capabilities of the jobs")
	return out
}

func runnerSelector(job model.Job) runner.Selector {
	if job.RunsOn == nil || job.Uses != "" {
		return runner.Selector{}
	}
	selector := runner.Selector{Group: strings.TrimSpace(job.RunsOn.Group.Value), OneText: job.RunsOn.Plumber.OneText}
	for _, s := range job.RunsOn.Labels {
		if text := strings.TrimSpace(s.Value); text != "" {
			selector.Labels = append(selector.Labels, text)
		}
	}
	return selector
}

func keyValues(text string) []string {
	const hidden = "\x00"
	masked := expression.ReplaceAll(text, func(e string) string { return strings.Repeat(hidden, len(e)) })
	var out []string
	start := 0
	for part := range strings.SplitSeq(masked, "/") {
		key, _, ok := strings.Cut(part, "=")
		if !ok || key == "" || strings.Contains(key, hidden) {
			return []string{text}
		}
		out = append(out, strings.TrimSpace(text[start:start+len(part)]))
		start += len(part) + 1
	}
	return out
}

func runnerLine(on model.RunsOn) int {
	if len(on.Labels) > 0 {
		return on.Labels[0].Line
	}
	return on.Group.Line
}
