package dataflow

import (
	"iter"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func Steps(doc *document.Document) iter.Seq2[*Tracer, document.Step] {
	return func(yield func(*Tracer, document.Step) bool) {
		steps := doc.AllSteps()
		tracers := tracersOf(doc, steps)
		for _, step := range steps {
			if !yield(tracers[step.Workflow], step) {
				return
			}
		}
	}
}

func tracersOf(doc *document.Document, steps []document.Step) map[*model.Workflow]*Tracer {
	tracers := map[*model.Workflow]*Tracer{}
	add := func(w *model.Workflow) {
		if tracers[w] == nil {
			tracers[w] = New(w)
		}
	}
	for _, w := range doc.AllWorkflows() {
		add(w)
	}
	for _, s := range steps {
		add(s.Workflow)
	}
	calls := newCallGraph(doc, steps, tracers)
	for _, t := range tracers {
		t.calls = calls
	}
	return tracers
}

func NotFollowed(doc *document.Document, what, limit string) {
	if limit != "" {
		doc.Degraded.NotRead(what, limit)
	}
}
