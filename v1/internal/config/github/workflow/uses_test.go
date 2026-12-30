package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUses(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "colliding_refs", "required_actions", "pinned_by_sha", "archived", "known_cves", "missing_refs", "lockfile_missing_refs", "authorized_sources", "mutable_remote_code"}, jsonKeys(t, Uses{}))
}
