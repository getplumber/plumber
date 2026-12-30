package workflow

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestPermissions(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "missing_permissions", "write_all_permissions"}, configtest.Keys[Permissions]())
}
