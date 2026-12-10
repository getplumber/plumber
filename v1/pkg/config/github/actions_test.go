package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestActions checks the JSON keys of Actions: each is the name of a
// control, the last part of its path.
func TestActions(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Actions{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_be_pinned_by_commit_sha", "must_come_from_authorized_sources", "must_not_be_archived", "refs_must_exist_upstream", "must_not_carry_known_cves", "must_not_execute_mutable_remote_code"}, jsonKeys(t, Actions{MustBePinnedByCommitSHA: &MustBePinnedByCommitSHA{}, MustComeFromAuthorizedSources: &MustComeFromAuthorizedSources{}, MustNotBeArchived: &MustNotBeArchived{}, RefsMustExistUpstream: &RefsMustExistUpstream{}, MustNotCarryKnownCVEs: &MustNotCarryKnownCVEs{}, MustNotExecuteMutableRemoteCode: &MustNotExecuteMutableRemoteCode{}}), "every control set")
}
