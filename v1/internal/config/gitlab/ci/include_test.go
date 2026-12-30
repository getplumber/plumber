package ci

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestInclude(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "colliding_refs", "outdated", "forbidden_versions", "pinned", "required_templates", "required_components", "authorized_components"}, configtest.Keys[Include]())
}
