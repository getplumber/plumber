package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestIncludes checks the JSON keys of Includes: each is the name of a
// control, the last part of its path.
func TestIncludes(t *testing.T) {
	t.Parallel()
	assert.Empty(t, jsonKeys(t, Includes{}), "every control left out")
	assert.ElementsMatch(t, []string{"must_be_up_to_date", "must_not_use_forbidden_versions"}, jsonKeys(t, Includes{MustBeUpToDate: &MustBeUpToDate{}, MustNotUseForbiddenVersions: &MustNotUseForbiddenVersions{}}), "every control set")
}
