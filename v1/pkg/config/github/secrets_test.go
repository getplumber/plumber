package github

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecrets(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "persisted_credentials", "inherited_secrets", "exported_context"}, jsonKeys(t, Secrets{}))
	assert.Equal(t, []string{"persisted_credentials", "inherited_secrets", "exported_context"}, checkNames(secrets()))
}
