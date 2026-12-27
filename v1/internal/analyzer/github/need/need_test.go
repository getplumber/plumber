package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "workflows", Paths: []string{"/.github/workflows/*"}, Offline: true}, Workflows)
	assert.Equal(t, check.Need{Name: "imports", Paths: []string{"action.yml", "action.yaml"}, Offline: true}, Imports)
	assert.Equal(t, check.Need{Name: "lockfile", Paths: []string{"/.github/workflows/actions.lock"}, Offline: true}, Lockfile)
	assert.Equal(t, check.Need{Name: "repositories"}, Repositories)
	assert.Equal(t, check.Need{Name: "revisions"}, Revisions)
	assert.Equal(t, check.Need{Name: "advisories"}, Advisories)
}
