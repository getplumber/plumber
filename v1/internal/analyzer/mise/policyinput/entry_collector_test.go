package policyinput

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestEntryCollector(t *testing.T) {
	t.Parallel()
	lockfile := &model.Lockfile{Tools: map[string][]model.LockfileTool{
		"age":  {{Version: "1.1", Specifiers: []string{"1", "1", "1.1"}}, {Version: "1.2", Specifiers: []string{"1"}}},
		"node": {{Version: "24.1", Specifiers: []string{"24", "24.1"}}},
	}}
	versions := func(tool string, found []model.LockfileTool) string {
		out := []string{tool}
		for _, t := range found {
			out = append(out, t.Version)
		}
		return strings.Join(out, " ")
	}
	type want struct {
		names   []string
		entries map[string]string
	}
	tests := []struct {
		name  string
		tools []model.Tool
		want  want
	}{
		{name: "no tool", want: want{entries: map[string]string{}}},
		{name: "a tool the lockfile doesn't have", tools: []model.Tool{{Name: "jq", Version: "1"}, {Name: "node", Version: "22"}}, want: want{names: []string{"", ""}, entries: map[string]string{}}},
		{name: "one entry under two requests", tools: []model.Tool{{Name: "core:nodejs", Version: "24"}, {Name: "node", Version: "24.1"}}, want: want{names: []string{"node 24", "node 24"}, entries: map[string]string{"node 24": "node 24.1"}}},
		{
			name: "several entries, then one of them", tools: []model.Tool{{Name: "age", Version: "1"}, {Name: "age", Version: "1.1"}, {Name: "age", Version: "1"}},
			want: want{names: []string{"age 1", "age 1.1", "age 1"}, entries: map[string]string{"age 1": "age 1.1 1.2", "age 1.1": "age 1.1"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := NewEntryCollector(lockfile, versions)
			var got want
			for _, tool := range tt.tools {
				got.names = append(got.names, c.Add(tool))
			}
			got.entries = c.Entries()
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEntryCollectorAddWithoutLockfile(t *testing.T) {
	t.Parallel()
	var c *EntryCollector[string]
	assert.Empty(t, c.Add(model.Tool{Name: "age"}))
}
