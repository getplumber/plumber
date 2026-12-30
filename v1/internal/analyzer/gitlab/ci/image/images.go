package image

import (
	"cmp"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
)

func jobImages(ci *model.Config) []sharedimage.Image {
	var images []sharedimage.Image
	for _, job := range ci.Jobs {
		img := ci.JobImage(job)
		if job.Plumber.Trigger || img == nil {
			continue
		}
		images = append(images, sharedimage.Image{
			Ref:      img.Name,
			Job:      job.Name,
			File:     cmp.Or(img.Plumber.File, job.Plumber.File, ci.Plumber.Path),
			Line:     img.Plumber.Line,
			Resolved: !strings.Contains(img.Name, "$"),
		})
	}
	return images
}
