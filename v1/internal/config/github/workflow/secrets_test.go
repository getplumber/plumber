package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecrets(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "inherited_secrets", "persisted_credentials", "exported_context"}, jsonKeys(t, Secrets{}))
}
