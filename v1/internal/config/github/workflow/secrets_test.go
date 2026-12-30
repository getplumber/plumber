package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestSecrets(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "inherited_secrets", "persisted_credentials", "exported_context"}, configtest.Keys[Secrets]())
}
