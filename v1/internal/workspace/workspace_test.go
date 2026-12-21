package workspace

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWorkspace(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		workspace any
	}{
		{name: "a directory", workspace: &Dir{}},
		{name: "a clone", workspace: &Clone{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Implements(t, (*Workspace)(nil), tt.workspace)
		})
	}
}
