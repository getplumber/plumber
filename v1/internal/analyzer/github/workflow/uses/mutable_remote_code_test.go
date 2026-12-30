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

func TestMutableRemoteCode(t *testing.T) {
	t.Parallel()
	ck := MutableRemoteCode(configworkflow.MutableRemoteCode{})
	assert.Equal(t, "mutable_remote_code", ck.Name)
	assert.Equal(t, "github.workflow.uses.mutable_remote_code", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Sources}, ck.Needs)
	assert.Len(t, ck.OfflineNotices, 1)
	sources, own := map[string]*document.Source{"acme/a@v1": {}}, &document.Source{Unread: []string{"index.js"}}
	got, err := ck.Input(&document.Document{ImportData: document.ImportData{Sources: sources, OwnSource: own}})
	require.NoError(t, err)
	assert.Equal(t, mutableRemoteCodeInput{References: []document.Reference{}, Sources: sources, Own: own}, got)
}
