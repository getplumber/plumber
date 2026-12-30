package permissions

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestWriteAllPermissions(t *testing.T) {
	t.Parallel()
	ck := WriteAllPermissions(configworkflow.WriteAllPermissions{})
	assert.Equal(t, "write_all_permissions", ck.Name)
	assert.Equal(t, "github.workflow.permissions.write_all_permissions", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows}, ck.Needs)
	doc := &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "build", Plumber: model.JobFacts{Line: 4}}}}}}
	got, err := ck.Input(doc)
	require.NoError(t, err)
	assert.Equal(t, permissionsOf(doc), got)
}
