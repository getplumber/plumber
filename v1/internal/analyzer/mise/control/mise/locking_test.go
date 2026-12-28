package mise

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

func TestPair(t *testing.T) {
	t.Parallel()
	c := read("mise.toml")
	by := read(".mise.toml")
	by.Settings = model.Settings{Lockfile: new(false), Plumber: model.SettingsFacts{LockfileLine: 2}}
	c.Lockfile.SetBy = []*document.Config{by}
	set := []lockfileSetBy{{Path: ".mise.toml", Line: 2}}
	assert.Equal(t, pairing{Path: "mise.toml", Lockfile: pairedLockfile{Path: "mise.lock", Known: true}, Settings: set}, pair(&document.Document{}, c))
	unread := &document.Document{Unread: []document.UnreadFile{{Path: "mise.lock"}, {Path: "a"}}}
	assert.Equal(t, pairing{Path: "mise.toml", Lockfile: pairedLockfile{Path: "mise.lock"}, Settings: set}, pair(unread, c))
}

func TestMatcher(t *testing.T) {
	t.Parallel()
	m := newMatcher(&model.Lockfile{Tools: map[string][]model.LockfileTool{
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
		assert.Equal(t, tt.want, m.entry(tt.tool), tt.name)
	}
	assert.Equal(t, map[string]string{"node 24": "node 24.1", "age 1": "age 1.1 1.2", "age 1.1": "age 1.1"}, m.entries)
	assert.Empty(t, (*matcher[string])(nil).entry(model.Tool{Name: "age"}))
}

func TestList(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{}, list(nil))
	assert.Equal(t, []string{"a"}, list([]string{"a"}))
}
