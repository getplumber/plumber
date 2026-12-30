package policyinput

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestLockfileIndexHas(t *testing.T) {
	t.Parallel()
	index := NewLockfileIndex(&model.Lockfile{Tools: map[string][]model.LockfileTool{"node": {{Version: "24.1", Specifiers: []string{"24", "24.1"}}}}})
	tests := []struct {
		name  string
		index *LockfileIndex
		tool  model.Tool
		want  bool
	}{
		{name: "a version", index: index, tool: model.Tool{Name: "node", Version: "24"}, want: true},
		{name: "a legacy name", index: index, tool: model.Tool{Name: "core:nodejs", Version: "24"}, want: true},
		{name: "no such version", index: index, tool: model.Tool{Name: "node", Version: "22"}},
		{name: "no such tool", index: index, tool: model.Tool{Name: "jq", Version: "1"}},
		{name: "no lockfile", tool: model.Tool{Name: "node", Version: "24"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.index.Has(tt.tool))
		})
	}
}
