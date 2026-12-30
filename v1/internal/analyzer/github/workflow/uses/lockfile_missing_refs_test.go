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

func TestLockfileMissingRefs(t *testing.T) {
	t.Parallel()
	ck := LockfileMissingRefs(configworkflow.LockfileMissingRefs{})
	assert.Equal(t, "lockfile_missing_refs", ck.Name)
	assert.Equal(t, "github.workflow.uses.lockfile_missing_refs", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, need.Lockfile}, ck.Needs)
	lockfile := &model.Lockfile{}
	got, err := ck.Input(&document.Document{Lockfile: lockfile})
	require.NoError(t, err)
	assert.Equal(t, lockfileInput{References: []document.Reference{}, Lockfile: lockfile, Callers: map[string][]document.Caller{}}, got)
}
