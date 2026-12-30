package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "pipeline", Offline: true}, Pipeline)
	assert.Equal(t, check.Need{Name: "all includes", Offline: true}, Includes)
	assert.Equal(t, check.Need{Name: "variables"}, VariableValues)
	assert.Equal(t, check.Need{Name: "project"}, Project)
	assert.Equal(t, check.Need{Name: "registry address"}, Registry)
	assert.Equal(t, check.Need{Name: "refs"}, IncludeRefs)
	assert.Equal(t, check.Need{Name: "scripts", Offline: true}, Scripts)
}

func TestWithPaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		needs []check.Need
		want  []check.Need
	}{
		{name: "alone", want: []check.Need{{Name: "variable list", Optional: true}}},
		{name: "after others", needs: []check.Need{Pipeline}, want: []check.Need{Pipeline, {Name: "variable list", Optional: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, WithPaths(tt.needs...))
		})
	}
}
