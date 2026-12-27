package actions

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/pkg/config/github"
)

func TestMissingRefs(t *testing.T) {
	t.Parallel()
	ck := MissingRefs(configgithub.MissingRefs{})
	assert.Equal(t, "missing_refs", ck.Name)
	assert.Equal(t, "github.actions.missing_refs", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Revisions}, ck.Needs)
	revisions := map[string]document.Revision{"acme/a@v1": {}}
	got, err := ck.Input(&document.Document{Facts: document.Facts{Revisions: revisions}})
	require.NoError(t, err)
	assert.Equal(t, missingRefsInput{References: []document.Reference{}, Revisions: revisions}, got)
}
