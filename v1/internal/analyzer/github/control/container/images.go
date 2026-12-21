package container

import (
	"strings"

	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func jobImages(workflows []*model.Workflow) []shared.Image {
	var images []shared.Image
	add := func(ref, job, file string, line int) {
		images = append(images, shared.Image{Ref: ref, Job: job, File: file, Line: line, Resolved: !strings.Contains(ref, "${{")})
	}
	for _, w := range workflows {
		for _, job := range w.Jobs {
			if c := job.Container; c != nil {
				refs := c.Resolved
				if len(refs) == 0 && c.Ref != "" {
					refs = []string{c.Ref}
				}
				for _, ref := range refs {
					add(ref, job.ID, w.Path, c.Line)
				}
			}
			for _, step := range job.Steps {
				if ref, ok := strings.CutPrefix(step.Uses, "docker://"); ok {
					add(ref, job.ID, w.Path, step.Line)
				}
			}
		}
	}
	return images
}
