package image

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
)

func TestJobImages(t *testing.T) {
	t.Parallel()
	def := &model.Image{Name: "ruby:3", Plumber: model.ImageFacts{File: "defaults.yml", Line: 1}}
	tests := []struct {
		name string
		ci   *model.Config
		want []sharedimage.Image
	}{
		{
			name: "the job's image, in the job's file",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Plumber: model.JobFacts{File: "jobs.yml"}, Image: &model.Image{Name: "node:22", Plumber: model.ImageFacts{Line: 3}}}}},
			want: []sharedimage.Image{{Ref: "node:22", Job: "build", File: "jobs.yml", Line: 3, Resolved: true}},
		},
		{
			name: "the image's own file first",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Plumber: model.JobFacts{File: "jobs.yml"}, Image: &model.Image{Name: "node:22", Plumber: model.ImageFacts{File: "base.yml", Line: 3}}}}},
			want: []sharedimage.Image{{Ref: "node:22", Job: "build", File: "base.yml", Line: 3, Resolved: true}},
		},
		{
			name: "the default image, in the CI file when the job has no file",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", DefaultImage: &model.Image{Name: "ruby:3", Plumber: model.ImageFacts{Line: 1}}}, Jobs: []model.Job{{Name: "test", Plumber: model.JobFacts{InheritDefaultImage: true}}}},
			want: []sharedimage.Image{{Ref: "ruby:3", Job: "test", File: ".gitlab-ci.yml", Line: 1, Resolved: true}},
		},
		{
			name: "the default image, in its own file",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", DefaultImage: def}, Jobs: []model.Job{{Name: "test", Plumber: model.JobFacts{InheritDefaultImage: true}}}},
			want: []sharedimage.Image{{Ref: "ruby:3", Job: "test", File: "defaults.yml", Line: 1, Resolved: true}},
		},
		{
			name: "a job that doesn't inherit the default image",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", DefaultImage: def}, Jobs: []model.Job{{Name: "test"}}},
		},
		{
			name: "a job whose chain isn't resolved doesn't get the default",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml", DefaultImage: def}, Jobs: []model.Job{{Name: "test", Plumber: model.JobFacts{InheritDefaultImage: true, Unresolved: true}}}},
		},
		{
			name: "a trigger job runs no image",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "deploy", Plumber: model.JobFacts{Trigger: true}, Image: &model.Image{Name: "node:22"}}}},
		},
		{
			name: "a variable that isn't resolved",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Image: &model.Image{Name: "$IMAGE"}}}},
			want: []sharedimage.Image{{Ref: "$IMAGE", Job: "build", File: ".gitlab-ci.yml"}},
		},
		{
			name: "an empty image, and no default",
			ci:   &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Image: &model.Image{}, Plumber: model.JobFacts{InheritDefaultImage: true}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, jobImages(tt.ci))
		})
	}
}
