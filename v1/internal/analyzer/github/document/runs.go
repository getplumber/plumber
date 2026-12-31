package document

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

const (
	workflowCall     = "workflow_call"
	maxGuardedRuns   = 64
	maxRunConditions = 16
)

type Run struct {
	Workflow   *model.Workflow
	Conditions []string
}

func (r Run) Events() []string {
	return slices.DeleteFunc(r.Workflow.On.Events(), func(e string) bool { return e == workflowCall })
}

func (r Run) under(condition string) Run {
	if condition == "" || slices.Contains(r.Conditions, condition) || len(r.Conditions) == maxRunConditions {
		return r
	}
	r.Conditions = append(slices.Clone(r.Conditions), condition)
	return r
}

func (d *Document) WorkflowsByKey() map[string]*model.Workflow {
	out := map[string]*model.Workflow{}
	for _, w := range d.Workflows {
		out[model.Reference{Path: w.Plumber.Path}.Key()] = w
	}
	maps.Copy(out, d.Imports.Own)
	for _, w := range d.Imports.Workflows {
		out[w.Plumber.Reference.Key()] = w
	}
	return out
}

func (d *Document) Runs() map[string][]Run {
	d.runsOnce.Do(func() { d.runs = d.findRuns() })
	return d.runs
}

func (d *Document) findRuns() map[string][]Run {
	s := starter{runs: map[string][]Run{}, workflows: d.WorkflowsByKey(), actions: d.actionsByKey()}
	for _, w := range d.Workflows {
		run := Run{Workflow: w, Conditions: []string{}}
		if len(run.Events()) == 0 {
			continue
		}
		s.runs[w.Plumber.Path] = append(s.runs[w.Plumber.Path], run)
		s.jobs(w, run)
	}
	return s.runs
}

type starter struct {
	runs      map[string][]Run
	workflows map[string]*model.Workflow
	actions   map[string]*model.Action
}

func (s *starter) jobs(w *model.Workflow, run Run) {
	for _, job := range w.Jobs {
		started := run.under(job.If)
		if ref, ok := model.WorkflowReference(job.Uses, w.Plumber.Reference); ok {
			if called := s.workflows[ref.Key()]; called != nil && called != run.Workflow {
				if next, added := s.add(called.Plumber.Path, started); added {
					s.jobs(called, next)
				}
			}
		}
		s.steps(job.Steps, w.Plumber.Reference, started)
	}
}

func (s *starter) steps(steps []model.Step, from model.Reference, run Run) {
	for _, step := range steps {
		ref, ok := model.ActionReference(step.Uses, from)
		if a := s.actions[ref.Key()]; ok && a != nil {
			if next, added := s.add(a.Plumber.Path, run.under(step.If)); added {
				s.steps(a.Runs.Steps, a.Plumber.Reference, next)
			}
		}
	}
}

func (s *starter) add(path string, run Run) (Run, bool) {
	guarded := 0
	for _, r := range s.runs[path] {
		if r.Workflow != run.Workflow {
			continue
		}
		if len(r.Conditions) == 0 || slices.Equal(r.Conditions, run.Conditions) {
			return run, false
		}
		guarded++
	}
	if guarded == maxGuardedRuns {
		run.Conditions = []string{}
	}
	s.runs[path] = append(s.runs[path], run)
	return run, true
}
