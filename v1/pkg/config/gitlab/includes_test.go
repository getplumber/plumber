package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIncludes(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "outdated", "forbidden_versions"}, jsonKeys(t, Includes{}))
	assert.Equal(t, []string{"outdated", "forbidden_versions"}, checkNames(includes()))
}
