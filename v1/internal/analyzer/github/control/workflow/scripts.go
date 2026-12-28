package workflow

import (
	"iter"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/trace"
)

func tracedSteps(doc *document.Document) iter.Seq2[*trace.Tracer, document.Step] {
	return func(yield func(*trace.Tracer, document.Step) bool) {
		var tracer *trace.Tracer
		var workflow *model.Workflow
		for _, step := range doc.AllSteps() {
			if workflow != step.Workflow {
				workflow, tracer = step.Workflow, trace.New(step.Workflow)
			}
			if !yield(tracer, step) {
				return
			}
		}
	}
}

func notFollowed(doc *document.Document, what, limit string) {
	if limit != "" {
		doc.Degraded.NotRead(what, limit)
	}
}

func fileEvents(doc *document.Document) map[string][]string {
	out := map[string][]string{}
	for file, runs := range doc.Runs() {
		for _, r := range runs {
			out[file] = append(out[file], r.Workflow.On.Events()...)
		}
	}
	for _, w := range doc.Workflows {
		out[w.Plumber.Path] = append(out[w.Plumber.Path], w.On.Events()...)
	}
	for file, events := range out {
		slices.Sort(events)
		out[file] = append([]string{}, slices.Compact(events)...)
	}
	return out
}
