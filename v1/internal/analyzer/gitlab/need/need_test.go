package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "pipeline", Right: Reporter, Offline: true}, Pipeline)
	assert.Equal(t, check.Need{Name: "all includes", Right: Reporter, Offline: true}, Includes)
	assert.Equal(t, check.Need{Name: "variables", Right: GroupOwner}, VariableValues)
	assert.Equal(t, check.Need{Name: "project", Right: Reporter}, Project)
	assert.Equal(t, check.Need{Name: "registry address", Right: Reporter}, Registry)
	assert.Equal(t, check.Need{Name: "refs", Right: Reporter}, IncludeRefs)
	assert.Equal(t, check.Need{Name: "scripts", Right: Reporter, Offline: true}, Scripts)
}

func TestWithPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		needs []check.Need
		want  []check.Need
	}{
		{name: "alone", want: []check.Need{{Name: "variable list", Right: Maintainer, Optional: true}}},
		{name: "after others", needs: []check.Need{Pipeline}, want: []check.Need{Pipeline, {Name: "variable list", Right: Maintainer, Optional: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, WithPaths(tt.needs...))
		})
	}
}
