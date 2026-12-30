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

func TestCollidingRefs(t *testing.T) {
	t.Parallel()
	ck := CollidingRefs(configworkflow.CollidingRefs{})
	assert.Equal(t, "colliding_refs", ck.Name)
	assert.Equal(t, "github.workflow.uses.colliding_refs", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Revisions, check.Optional(need.Lockfile)}, ck.Needs)
	revisions := map[string]document.Revision{"acme/a@v1": {Tag: &document.Head{Commit: "abc"}}}
	lockfile := &model.Lockfile{}
	got, err := ck.Input(&document.Document{ImportData: document.ImportData{Revisions: revisions}, Lockfile: lockfile})
	require.NoError(t, err)
	assert.Equal(t, collidingRefsInput{
		References: []document.Reference{}, Revisions: revisions, Lockfile: lockfile, Callers: map[string][]document.Caller{},
	}, got)
}
