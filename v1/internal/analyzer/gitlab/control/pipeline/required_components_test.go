package pipeline

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestRequiredComponents(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.RequiredComponents{Required: "a", RequiredGroups: [][]string{{"b"}}}
	ck := RequiredComponents(cfg)
	assert.Equal(t, "required_components", ck.Name)
	assert.Equal(t, "gitlab.pipeline.required_components", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, requiredOf(doc, true, cfg.Required, cfg.RequiredGroups), got)
}
