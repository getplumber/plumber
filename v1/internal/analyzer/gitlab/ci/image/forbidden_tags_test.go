package image

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

func TestForbiddenTags(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.Default().CI.Image.ForbiddenTags
	ck := ForbiddenTags(cfg)
	assert.Equal(t, "forbidden_tags", ck.Name)
	assert.Equal(t, "gitlab.ci.image.forbidden_tags", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, check.Optional(need.VariableValues), check.Optional(need.Project), check.Optional(need.Registry), check.Optional(need.VariableSettings)}, ck.Needs)
	doc := &document.Document{CI: &model.Config{Plumber: model.ConfigFacts{Path: ".gitlab-ci.yml"}, Jobs: []model.Job{{Name: "build", Image: &model.Image{Name: "node", Plumber: model.ImageFacts{Line: 2}}}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	data, err := json.Marshal(got)
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"config": {"tags": ["latest", "dev", "development", "staging", "main", "master"], "must_be_pinned_by_digest": true, "exempt_images": []},
		"images": [{"ref": "node", "job": "build", "file": ".gitlab-ci.yml", "line": 2, "resolved": true, "tag": "", "digest": "", "repository": "docker.io/library/node"}]
	}`, string(data))
}
