package include

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestRequiredTemplates(t *testing.T) {
	t.Parallel()
	cfg := configci.RequiredTemplates{Required: setting.Required{Required: "a"}}
	ck := RequiredTemplates(cfg)
	assert.Equal(t, "required_templates", ck.Name)
	assert.Equal(t, "gitlab.ci.include.required_templates", ck.Policy)
	assert.Equal(t, []check.Need{need.Pipeline, need.Includes}, ck.Needs)
	doc := &document.Document{CI: &model.Config{}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, requiredOf(doc, false, cfg.Required), got)
}
