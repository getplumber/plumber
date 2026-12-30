package policyinput

import (
	"fmt"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type EntryCollector[E any] struct {
	index   *LockfileIndex
	build   func(tool string, found []model.LockfileTool) E
	names   map[string]string
	entries map[string]E
}

func NewEntryCollector[E any](l *model.Lockfile, build func(tool string, found []model.LockfileTool) E) *EntryCollector[E] {
	return &EntryCollector[E]{index: NewLockfileIndex(l), build: build, names: map[string]string{}, entries: map[string]E{}}
}

func (c *EntryCollector[E]) Add(t model.Tool) (name string) {
	if c == nil || !c.index.Has(t) {
		return ""
	}
	key := keyOf(t)
	positions := c.index.positions[key]
	same := fmt.Sprint(key.tool, positions)
	if known, ok := c.names[same]; ok {
		return known
	}
	var found []model.LockfileTool
	for _, i := range positions {
		found = append(found, c.index.tools[key.tool][i])
	}
	name = key.tool + " " + key.version
	c.names[same], c.entries[name] = name, c.build(key.tool, found)
	return name
}

func (c *EntryCollector[E]) Entries() map[string]E {
	return c.entries
}
