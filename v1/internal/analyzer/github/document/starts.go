package document

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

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

func (d *Document) StartedBy() map[string][]*model.Workflow {
	d.startsOnce.Do(func() { d.starts = d.findStarts() })
	return d.starts
}

func (d *Document) findStarts() map[string][]*model.Workflow {
	s := starter{starts: map[string][]*model.Workflow{}, workflows: d.WorkflowsByKey(), actions: d.actionsByKey()}
	for _, w := range d.Workflows {
		if len(w.StartEvents()) > 0 && s.add(w.Plumber.Path, w) {
			s.jobs(w, w)
		}
	}
	return s.starts
}

type starter struct {
	starts    map[string][]*model.Workflow
	workflows map[string]*model.Workflow
	actions   map[string]*model.Action
}

func (s *starter) jobs(w, start *model.Workflow) {
	for _, job := range w.Jobs {
		if ref, ok := model.WorkflowReference(job.Uses, w.Plumber.Reference); ok {
			if called := s.workflows[ref.Key()]; called != nil && s.add(called.Plumber.Path, start) {
				s.jobs(called, start)
			}
		}
		s.steps(job.Steps, w.Plumber.Reference, start)
	}
}

func (s *starter) steps(steps []model.Step, from model.Reference, start *model.Workflow) {
	for _, step := range steps {
		ref, ok := model.ActionReference(step.Uses, from)
		if a := s.actions[ref.Key()]; ok && a != nil && s.add(a.Plumber.Path, start) {
			s.steps(a.Runs.Steps, a.Plumber.Reference, start)
		}
	}
}

func (s *starter) add(path string, start *model.Workflow) bool {
	if slices.Contains(s.starts[path], start) {
		return false
	}
	s.starts[path] = append(s.starts[path], start)
	return true
}
