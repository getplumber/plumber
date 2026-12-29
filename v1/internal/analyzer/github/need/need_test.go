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

func TestWithPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		needs []check.Need
		want  []check.Need
	}{
		{name: "alone", want: []check.Need{{Name: "environments", Optional: true}, {Name: "workflow states", Optional: true}}},
		{name: "after others", needs: []check.Need{Imports}, want: []check.Need{Imports, {Name: "environments", Optional: true}, {Name: "workflow states", Optional: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, WithPaths(tt.needs...))
		})
	}
}
