package uses

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestMissingRefs(t *testing.T) {
	t.Parallel()
	ck := MissingRefs(configworkflow.MissingRefs{})
	assert.Equal(t, "missing_refs", ck.Name)
	assert.Equal(t, "github.workflow.uses.missing_refs", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Revisions}, ck.Needs)
	revisions := map[string]document.Revision{"acme/a@v1": {}}
	got, err := ck.Input(&document.Document{ImportData: document.ImportData{Revisions: revisions}})
	require.NoError(t, err)
	assert.Equal(t, missingRefsInput{References: []document.Reference{}, Revisions: revisions}, got)
}
