package container

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
)

func images(doc *document.Document) []sharedimage.Image {
	var out []sharedimage.Image
	add := func(ref, job, file string, line int) {
		out = append(out, sharedimage.Image{Ref: ref, Job: job, File: file, Line: line, Resolved: !strings.Contains(ref, "${{")})
	}
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			c := job.Container
			if c == nil {
				continue
			}
			for _, ref := range c.References() {
				add(ref, job.ID, w.Plumber.Path, c.Plumber.Line)
			}
		}
	}
	for _, a := range doc.Actions() {
		if ref, ok := strings.CutPrefix(a.Runs.Image, model.DockerPrefix); ok {
			add(ref, "", a.Plumber.Path, a.Runs.Plumber.ImageLine)
		}
	}
	for _, step := range doc.AllSteps() {
		if ref, ok := strings.CutPrefix(step.Uses, model.DockerPrefix); ok {
			add(ref, step.Job.ID, step.Workflow.Plumber.Path, step.Plumber.Line)
		}
	}
	return out
}
