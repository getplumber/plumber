package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestTriggers(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "untrusted_cache_writes", "dangerous_triggers", "untrusted_checkout", "untrusted_artifacts"}, configtest.Keys[Triggers]())
}
