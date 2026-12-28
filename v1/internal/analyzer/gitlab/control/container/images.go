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
		img := ci.JobImage(job)
		if job.Plumber.Trigger || img == nil {
			continue
		}
		images = append(images, shared.Image{
			Ref:      img.Name,
			Job:      job.Name,
			File:     cmp.Or(img.Plumber.File, job.Plumber.File, ci.Plumber.Path),
			Line:     img.Plumber.Line,
			Resolved: !strings.Contains(img.Name, "$"),
		})
	}
	return images
}
