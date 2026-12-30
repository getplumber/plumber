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

func TestPinnedBySHA(t *testing.T) {
	t.Parallel()
	ck := PinnedBySHA(configworkflow.PinnedBySHA{TrustedOwners: []string{"Actions", "Acme/CI/Sub"}})
	assert.Equal(t, "pinned_by_sha", ck.Name)
	assert.Equal(t, "github.workflow.uses.pinned_by_sha", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports, check.Optional(need.Revisions), check.Optional(need.Lockfile)}, ck.Needs)
	assert.Equal(t, []check.OfflineNotice{
		{Text: "the releases of the actions aren't read, so pinned_by_sha also flags the tag of an immutable release"},
		{Text: "the repository isn't known without GITHUB_REPOSITORY, so its own actions and its owner's aren't recognized", Unless: []string{"GITHUB_REPOSITORY"}},
	}, ck.OfflineNotices)
	got, err := ck.Input(&document.Document{Repository: "github.com/O/R"})
	require.NoError(t, err)
	assert.Equal(t, pinnedInput{
		References: []document.Reference{}, Callers: map[string][]document.Caller{}, Repository: "o/r",
		Config: pinnedSettings{TrustedOwners: []string{"actions", "acme/ci/Sub"}},
	}, got)
}
