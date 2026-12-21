package github

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/control/container"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestForbiddenTags(t *testing.T) {
	t.Parallel()
	cfg := configgithub.Default().Container.ForbiddenTags
	ck := forbiddenTags(cfg)
	assert.Equal(t, "forbidden_tags", ck.Name)
	assert.Equal(t, "github.container.forbidden_tags", ck.Policy)
	assert.Equal(t, []check.Need{workflows}, ck.Needs)
	doc := &Document{Workflows: []*model.Workflow{{Path: "ci.yml", Jobs: []model.Job{{ID: "build", Container: &model.Image{Ref: "node", Line: 4}}}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"config": {"tags": ["latest", "dev", "development", "staging", "main", "master"], "must_be_pinned_by_digest": true, "exempt_images": []},
		"images": [{"ref": "node", "job": "build", "file": "ci.yml", "line": 4, "resolved": true, "tag": "", "digest": "", "repository": "docker.io/library/node"}]
	}`, string(data))
}

func TestJobImages(t *testing.T) {
	t.Parallel()
	workflow := func(jobs ...model.Job) []*model.Workflow {
		return []*model.Workflow{{Path: "ci.yml", Jobs: jobs}}
	}
	image := func(ref string, line int) container.Image {
		return container.Image{Ref: ref, Job: "build", File: "ci.yml", Line: line, Resolved: true}
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		want      []container.Image
	}{
		{
			name:      "the job's container",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{Ref: "node:22", Line: 4}}),
			want:      []container.Image{image("node:22", 4)},
		},
		{
			name: "each image of a matrix, at the container's line",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{
				Ref: "${{ matrix.image }}", Line: 4, Resolved: []string{"node:22", "node:latest"},
			}}),
			want: []container.Image{image("node:22", 4), image("node:latest", 4)},
		},
		{
			name: "docker:// steps",
			workflows: workflow(model.Job{ID: "build", Steps: []model.Step{
				{Uses: "actions/checkout@v6", Line: 6},
				{Uses: "docker://alpine:3", Line: 7},
			}}),
			want: []container.Image{image("alpine:3", 7)},
		},
		{
			name:      "an expression that isn't resolved",
			workflows: workflow(model.Job{ID: "build", Container: &model.Image{Ref: "${{ matrix.image }}", Line: 4}}),
			want:      []container.Image{{Ref: "${{ matrix.image }}", Job: "build", File: "ci.yml", Line: 4}},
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
