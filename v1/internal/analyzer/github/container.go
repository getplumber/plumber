package github

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func forbiddenTags(cfg configgithub.ForbiddenTags) check.Check {
	settings := container.ForbiddenTagsSettings{
		Tags:                 cfg.Tags,
		MustBePinnedByDigest: cfg.MustBePinnedByDigest,
		ExemptImages:         cfg.ExemptImages,
	}
	return check.New("forbidden_tags", "github.container.forbidden_tags", cfg, func(doc *Document) (any, error) {
		return container.ForbiddenTagsInput(jobImages(doc.Workflows), settings), nil
	}).Reads(workflows)
}

func jobImages(workflows []*model.Workflow) []container.Image {
	var images []container.Image
	add := func(ref, job, file string, line int) {
		images = append(images, container.Image{Ref: ref, Job: job, File: file, Line: line, Resolved: !strings.Contains(ref, "${{")})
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
