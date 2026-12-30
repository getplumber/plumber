package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTriggers(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "untrusted_cache_writes", "dangerous_triggers", "untrusted_checkout", "untrusted_artifacts"}, jsonKeys(t, Triggers{}))
}
