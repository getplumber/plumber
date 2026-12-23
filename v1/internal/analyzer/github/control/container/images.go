package container

import (
	"slices"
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
	steps := func(all []model.Step, job, file string) {
		for _, step := range all {
			if ref, ok := strings.CutPrefix(step.Uses, model.DockerPrefix); ok {
				add(ref, job, file, step.Line)
			}
		}
	}
	for _, w := range slices.Concat(doc.Workflows, doc.Imports.Workflows) {
		for _, job := range w.Jobs {
			if c := job.Container; c != nil {
				refs := c.Resolved
				if len(refs) == 0 && c.Image != "" {
					refs = []string{c.Image}
				}
				for _, ref := range refs {
					add(ref, job.ID, w.Path, c.Line)
				}
			}
			steps(job.Steps, job.ID, w.Path)
		}
	}
	for _, a := range doc.Imports.Actions {
		if ref, ok := strings.CutPrefix(a.Runs.Image, model.DockerPrefix); ok {
			add(ref, "", a.Path, a.Runs.ImageLine)
		}
		steps(a.Runs.Steps, "", a.Path)
	}
	return out
}
