package container

import (
	"strings"

	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func images(doc *document.Document) []shared.Image {
	var out []shared.Image
	add := func(ref, job, file string, line int) {
		out = append(out, shared.Image{Ref: ref, Job: job, File: file, Line: line, Resolved: !strings.Contains(ref, "${{")})
	}
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			c := job.Container
			if c == nil {
				continue
			}
			refs := c.Resolved
			if len(refs) == 0 && c.Image != "" {
				refs = []string{c.Image}
			}
			for _, ref := range refs {
				add(ref, job.ID, w.Path, c.Line)
			}
		}
	}
	for _, a := range doc.Imports.Actions {
		if ref, ok := strings.CutPrefix(a.Runs.Image, model.DockerPrefix); ok {
			add(ref, "", a.Path, a.Runs.ImageLine)
		}
	}
	for _, step := range doc.AllSteps() {
		if ref, ok := strings.CutPrefix(step.Uses, model.DockerPrefix); ok {
			add(ref, step.Job.ID, step.Workflow.Path, step.Line)
		}
	}
	return out
}
