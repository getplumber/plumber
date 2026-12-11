package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestActions(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "pinned_by_sha", "authorized_sources", "archived", "missing_refs", "known_cves", "mutable_remote_code"}, jsonKeys(t, Actions{}))
	assert.Equal(t, []string{"pinned_by_sha", "authorized_sources", "archived", "missing_refs", "known_cves", "mutable_remote_code"}, checkNames(actions()))
}
