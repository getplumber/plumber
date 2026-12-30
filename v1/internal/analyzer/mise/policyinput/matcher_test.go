package policyinput

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestMatcher(t *testing.T) {
	t.Parallel()
	m := NewMatcher(&model.Lockfile{Tools: map[string][]model.LockfileTool{
		"age":  {{Version: "1.1", Specifiers: []string{"1", "1", "1.1"}}, {Version: "1.2", Specifiers: []string{"1"}}},
		"node": {{Version: "24.1", Specifiers: []string{"24", "24.1"}}},
	}}, func(name string, found []model.LockfileTool) string {
		versions := []string{name}
		for _, t := range found {
			versions = append(versions, t.Version)
		}
		return strings.Join(versions, " ")
	})
	tests := []struct {
		name string
		tool model.Tool
		want string
	}{
		{name: "no such tool", tool: model.Tool{Name: "jq", Version: "1"}},
		{name: "no such version", tool: model.Tool{Name: "node", Version: "22"}},
		{name: "a legacy name", tool: model.Tool{Name: "core:nodejs", Version: "24"}, want: "node 24"},
		{name: "an entry already given", tool: model.Tool{Name: "node", Version: "24.1"}, want: "node 24"},
		{name: "several entries", tool: model.Tool{Name: "age", Version: "1"}, want: "age 1"},
		{name: "one of them", tool: model.Tool{Name: "age", Version: "1.1"}, want: "age 1.1"},
		{name: "again", tool: model.Tool{Name: "age", Version: "1"}, want: "age 1"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want != "", m.Has(tt.tool), tt.name)
		assert.Equal(t, tt.want, m.Entry(tt.tool), tt.name)
	}
	assert.Equal(t, map[string]string{"node 24": "node 24.1", "age 1": "age 1.1 1.2", "age 1.1": "age 1.1"}, m.Entries)
	assert.False(t, (*Matcher[string])(nil).Has(model.Tool{Name: "age"}))
	assert.Empty(t, (*Matcher[string])(nil).Entry(model.Tool{Name: "age"}))
}
