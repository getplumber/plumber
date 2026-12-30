package dataflow

import (
	"iter"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func Steps(doc *document.Document) iter.Seq2[*Tracer, document.Step] {
	return func(yield func(*Tracer, document.Step) bool) {
		var tracer *Tracer
		var workflow *model.Workflow
		for _, step := range doc.AllSteps() {
			if workflow != step.Workflow {
				workflow, tracer = step.Workflow, New(step.Workflow)
			}
			if !yield(tracer, step) {
				return
			}
		}
	}
}

func NotFollowed(doc *document.Document, what, limit string) {
	if limit != "" {
		doc.Degraded.NotRead(what, limit)
	}
}
