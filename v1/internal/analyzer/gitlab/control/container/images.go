package container

import (
	"cmp"
	"strings"

	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func jobImages(ci *model.Config) []shared.Image {
	var images []shared.Image
	for _, job := range ci.Jobs {
		img := jobImage(ci, job)
		if job.Trigger || img == nil {
			continue
		}
		images = append(images, shared.Image{
			Ref:      img.Ref,
			Job:      job.Name,
			File:     cmp.Or(img.File, job.File, ci.Path),
			Line:     img.Line,
			Resolved: !strings.Contains(img.Ref, "$"),
		})
	}
	return images
}

func jobImage(ci *model.Config, job model.Job) *model.Image {
	if job.Image != nil && job.Image.Ref != "" {
		return job.Image
	}
	if job.InheritDefaultImage && !job.Unresolved && ci.Default != nil && ci.Default.Ref != "" {
		return ci.Default
	}
	return nil
}
