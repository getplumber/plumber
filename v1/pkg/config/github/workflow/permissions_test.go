package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPermissions(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "missing_permissions", "write_all_permissions"}, jsonKeys(t, Permissions{}))
}
