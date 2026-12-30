package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestInclude(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "colliding_refs", "outdated", "forbidden_versions", "pinned", "required_templates", "required_components", "authorized_components"}, jsonKeys(t, Include{}))
}
