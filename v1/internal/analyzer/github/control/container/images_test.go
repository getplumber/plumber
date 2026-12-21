package container

import (
	"testing"

	"github.com/stretchr/testify/assert"

	shared "github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestJobImages(t *testing.T) {
	t.Parallel()
	workflow := func(jobs ...model.Job) []*model.Workflow {
		return []*model.Workflow{{Path: "ci.yml", Jobs: jobs}}
	}
	image := func(ref string, line int) shared.Image {
		return shared.Image{Ref: ref, Job: "build", File: "ci.yml", Line: line, Resolved: true}
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		want      []shared.Image
	}{
		{
			name:      "the job's container",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{Ref: "node:22", Line: 4}}),
			want:      []shared.Image{image("node:22", 4)},
		},
		{
			name: "each image of a matrix, at the container's line",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{
				Ref: "${{ matrix.image }}", Line: 4, Resolved: []string{"node:22", "node:latest"},
			}}),
			want: []shared.Image{image("node:22", 4), image("node:latest", 4)},
		},
		{
			name: "docker:// steps",
			workflows: workflow(model.Job{ID: "build", Steps: []model.Step{
				{Uses: "actions/checkout@v6", Line: 6},
				{Uses: "docker://alpine:3", Line: 7},
			}}),
			want: []shared.Image{image("alpine:3", 7)},
		},
		{
			name:      "an expression that isn't resolved",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{Ref: "${{ matrix.image }}", Line: 4}}),
			want:      []shared.Image{{Ref: "${{ matrix.image }}", Job: "build", File: "ci.yml", Line: 4}},
		},
		{
			name:      "an empty container",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{Line: 4}}),
		},
		{name: "no workflow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, jobImages(tt.workflows))
		})
	}
}
