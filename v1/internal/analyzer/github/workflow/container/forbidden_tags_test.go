package container

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/internal/config/github"
)

func TestForbiddenTags(t *testing.T) {
	t.Parallel()
	cfg := configgithub.Default().Workflow.Container.ForbiddenTags
	ck := ForbiddenTags(cfg)
	assert.Equal(t, "forbidden_tags", ck.Name)
	assert.Equal(t, "github.workflow.container.forbidden_tags", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	doc := &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "build", Container: &model.Container{Image: "node", Plumber: model.ContainerFacts{Line: 4}}}}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"config": {"tags": ["latest", "dev", "development", "staging", "main", "master"], "must_be_pinned_by_digest": true, "exempt_images": []},
		"images": [{"ref": "node", "job": "build", "file": "ci.yml", "line": 4, "resolved": true, "tag": "", "digest": "", "repository": "docker.io/library/node"}]
	}`, string(data))
}
