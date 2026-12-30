package uses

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

func TestArchived(t *testing.T) {
	t.Parallel()
	ck := Archived(configworkflow.Archived{})
	assert.Equal(t, "archived", ck.Name)
	assert.Equal(t, "github.workflow.uses.archived", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Repositories}, ck.Needs)
	repositories := map[string]model.Repository{"acme/a": {IsArchived: true}}
	got, err := ck.Input(&document.Document{ImportData: document.ImportData{Repositories: repositories}})
	require.NoError(t, err)
	assert.Equal(t, archivedInput{References: []document.Reference{}, Repositories: repositories}, got)
}
