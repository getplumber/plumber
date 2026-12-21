package container

import (
	"testing"

	"github.com/stretchr/testify/assert"

	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestJobImages(t *testing.T) {
	t.Parallel()
	def := &model.Image{Ref: "ruby:3", File: "defaults.yml", Line: 1}
	tests := []struct {
		name string
		ci   *model.Config
		want []shared.Image
	}{
		{
			name: "the job's image, in the job's file",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{Name: "build", File: "jobs.yml", Image: &model.Image{Ref: "node:22", Line: 3}}}},
			want: []shared.Image{{Ref: "node:22", Job: "build", File: "jobs.yml", Line: 3, Resolved: true}},
		},
		{
			name: "the image's own file first",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{Name: "build", File: "jobs.yml", Image: &model.Image{Ref: "node:22", File: "base.yml", Line: 3}}}},
			want: []shared.Image{{Ref: "node:22", Job: "build", File: "base.yml", Line: 3, Resolved: true}},
		},
		{
			name: "the default image, in the CI file when the job has no file",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Default: &model.Image{Ref: "ruby:3", Line: 1}, Jobs: []model.Job{{Name: "test", InheritDefaultImage: true}}},
			want: []shared.Image{{Ref: "ruby:3", Job: "test", File: ".gitlab-ci.yml", Line: 1, Resolved: true}},
		},
		{
			name: "the default image, in its own file",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Default: def, Jobs: []model.Job{{Name: "test", InheritDefaultImage: true}}},
			want: []shared.Image{{Ref: "ruby:3", Job: "test", File: "defaults.yml", Line: 1, Resolved: true}},
		},
		{
			name: "a job that doesn't inherit the default image",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Default: def, Jobs: []model.Job{{Name: "test"}}},
		},
		{
			name: "a job whose chain isn't resolved doesn't get the default",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Default: def, Jobs: []model.Job{{Name: "test", InheritDefaultImage: true, Unresolved: true}}},
		},
		{
			name: "a trigger job runs no image",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{Name: "deploy", Trigger: true, Image: &model.Image{Ref: "node:22"}}}},
		},
		{
			name: "a variable that isn't resolved",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{Name: "build", Image: &model.Image{Ref: "$IMAGE"}}}},
			want: []shared.Image{{Ref: "$IMAGE", Job: "build", File: ".gitlab-ci.yml"}},
		},
		{
			name: "an empty image, and no default",
			ci:   &model.Config{Path: ".gitlab-ci.yml", Jobs: []model.Job{{Name: "build", Image: &model.Image{}, InheritDefaultImage: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, jobImages(tt.ci))
		})
	}
}

func TestJobImage(t *testing.T) {
	t.Parallel()
	own := &model.Image{Ref: "node:22"}
	def := &model.Image{Ref: "ruby:3"}
	tests := []struct {
		name string
		ci   *model.Config
		job  model.Job
		want *model.Image
	}{
		{name: "its own", ci: &model.Config{Default: def}, job: model.Job{Image: own, InheritDefaultImage: true}, want: own},
		{name: "the default", ci: &model.Config{Default: def}, job: model.Job{InheritDefaultImage: true}, want: def},
		{name: "an empty default", ci: &model.Config{Default: &model.Image{}}, job: model.Job{InheritDefaultImage: true}},
		{name: "none", ci: &model.Config{}, job: model.Job{InheritDefaultImage: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, jobImage(tt.ci, tt.job))
		})
	}
}
