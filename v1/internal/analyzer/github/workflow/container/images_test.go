package container

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	sharedimage "github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
)

func TestImages(t *testing.T) {
	t.Parallel()
	workflow := func(jobs ...model.Job) []*model.Workflow {
		return []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: jobs}}
	}
	image := func(ref string, line int) sharedimage.Image {
		return sharedimage.Image{Ref: ref, Job: "build", File: "ci.yml", Line: line, Resolved: true}
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		imports   document.Imports
		want      []sharedimage.Image
	}{
		{
			name:      "the job's container",
			workflows: workflow(model.Job{ID: "build", Container: &model.Container{Image: "node:22", Plumber: model.ContainerFacts{Line: 4}}}),
			want:      []sharedimage.Image{image("node:22", 4)},
		},
		{
			name: "each image of a matrix, at the container's line",
			workflows: workflow(model.Job{ID: "build", Container: &model.Container{
				Image: "${{ matrix.image }}", Plumber: model.ContainerFacts{Line: 4, Resolved: []string{"node:22", "node:latest"}},
			}}),
			want: []sharedimage.Image{image("node:22", 4), image("node:latest", 4)},
		},
		{
			name: "docker:// steps",
			workflows: workflow(model.Job{ID: "build", Steps: []model.Step{
				{Uses: "actions/checkout@v6", Plumber: model.StepFacts{Line: 6}},
				{Uses: "docker://alpine:3", Plumber: model.StepFacts{Line: 7}},
			}}),
			want: []sharedimage.Image{image("alpine:3", 7)},
		},
		{
			name:      "an expression that isn't resolved",
			workflows: workflow(model.Job{ID: "build", Container: &model.Container{Image: "${{ matrix.image }}", Plumber: model.ContainerFacts{Line: 4}}}),
			want:      []sharedimage.Image{{Ref: "${{ matrix.image }}", Job: "build", File: "ci.yml", Line: 4}},
		},
		{
			name:      "an empty container",
			workflows: workflow(model.Job{ID: "build", Container: &model.Container{Plumber: model.ContainerFacts{Line: 4}}}),
		},
		{
			name: "imports: a workflow, the image of a docker action, and the docker:// steps of a composite one",
			imports: document.Imports{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "w.yml"}, Jobs: []model.Job{{
					ID: "b", Container: &model.Container{Image: "go:1", Plumber: model.ContainerFacts{Line: 2}}, Steps: []model.Step{{Uses: "./a"}, {Uses: "./b"}, {Uses: "./c"}},
				}}}},
				Actions: []*model.Action{
					{Plumber: model.File{Path: "a/action.yml", Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Using: "docker", Image: "docker://alpine:3", Plumber: model.RunsFacts{ImageLine: 3}}},
					{Plumber: model.File{Path: "b/action.yml", Reference: model.Reference{Path: "b"}}, Runs: model.Runs{Steps: []model.Step{{Uses: "acme/a@v1", Plumber: model.StepFacts{Line: 4}}, {Uses: "docker://node:22", Plumber: model.StepFacts{Line: 5}}}}},
					{Plumber: model.File{Path: "c/action.yml", Reference: model.Reference{Path: "c"}}, Runs: model.Runs{Using: "docker", Image: "Dockerfile", Plumber: model.RunsFacts{ImageLine: 3}}},
				},
			},
			want: []sharedimage.Image{
				{Ref: "go:1", Job: "b", File: "w.yml", Line: 2, Resolved: true},
				{Ref: "alpine:3", File: "a/action.yml", Line: 3, Resolved: true},
				{Ref: "node:22", File: "b/action.yml", Line: 5, Resolved: true},
			},
		},
		{name: "no workflow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, images(&document.Document{Workflows: tt.workflows, Imports: tt.imports}))
		})
	}
}
