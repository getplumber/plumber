package pipeline

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func TestRequiredTemplates(t *testing.T) {
	t.Parallel()
	cfg := configgitlab.RequiredTemplates{Required: control.Required{Required: "a"}}
	ck := RequiredTemplates(cfg)
	assert.Equal(t, "required_templates", ck.Name)
	assert.Equal(t, "gitlab.pipeline.required_templates", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, requiredOf(doc, false, cfg.Required), got)
}
