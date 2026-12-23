package actions

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestArchived(t *testing.T) {
	t.Parallel()
	ck := Archived(configgithub.Archived{})
	assert.Equal(t, "archived", ck.Name)
	assert.Equal(t, "github.actions.archived", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Repositories}, ck.Needs)
	repositories := map[string]model.Repository{"acme/a": {IsArchived: true}}
	got, err := ck.Input(&document.Document{Facts: document.Facts{Repositories: repositories}})
	require.NoError(t, err)
	assert.Equal(t, archivedInput{References: []document.Reference{}, Repositories: repositories}, got)
}
