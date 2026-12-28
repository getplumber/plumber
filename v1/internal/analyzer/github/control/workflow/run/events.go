package run

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
)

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
