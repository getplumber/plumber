package control

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtection(t *testing.T) {
	t.Parallel()
	checks := []Check{{Name: "one"}, {Name: "two"}}
	got := Protection(checks...)
	assert.Equal(t, "protection", got.Name)
	assert.NotEmpty(t, got.Description)
	assert.Equal(t, checks, got.Checks)
}

func TestProtectionChecks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		check Check
		name  string
		id    string
	}{
		{check: ProtectedBranches(), name: "branches", id: "CTRL-501"},
		{check: ProtectedTags(), name: "tags", id: "CTRL-510"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.name, tt.check.Name)
			assert.Equal(t, tt.id, tt.check.ID)
			assert.NotEmpty(t, tt.check.Issues)
			assert.Empty(t, tt.check.Providers, "config.NewCatalog sets the providers")
		})
	}
}
