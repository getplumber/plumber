package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "workflows", Right: ReadContents, Paths: []string{"/.github/workflows/*"}, Offline: true}, Workflows)
	assert.Equal(t, check.Need{Name: "imports", Right: ReadContents, Paths: []string{"action.yml", "action.yaml"}, Offline: true}, Imports)
	assert.Equal(t, check.Need{Name: "lockfile", Right: ReadContents, Paths: []string{"/.github/workflows/actions.lock"}, Offline: true}, Lockfile)
	assert.Equal(t, check.Need{Name: "repositories", Right: ReadContents}, Repositories)
	assert.Equal(t, check.Need{Name: "revisions", Right: ReadContents}, Revisions)
	assert.Equal(t, check.Need{Name: "advisories", Right: ReadContents}, Advisories)
}

func TestWithPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		needs []check.Need
		want  []check.Need
	}{
		{name: "alone", want: []check.Need{{Name: "environments", Right: ReadActions, Optional: true}, {Name: "workflow states", Right: ReadActions, Optional: true}}},
		{name: "after others", needs: []check.Need{Imports}, want: []check.Need{Imports, {Name: "environments", Right: ReadActions, Optional: true}, {Name: "workflow states", Right: ReadActions, Optional: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, WithPaths(tt.needs...))
		})
	}
}
