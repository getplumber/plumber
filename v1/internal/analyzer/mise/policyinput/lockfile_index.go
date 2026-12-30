package policyinput

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type lockfileKey struct {
	tool    string
	version string
}

type LockfileIndex struct {
	tools     map[string][]model.LockfileTool
	positions map[lockfileKey][]int
}

func NewLockfileIndex(l *model.Lockfile) *LockfileIndex {
	index := &LockfileIndex{tools: l.Tools, positions: map[lockfileKey][]int{}}
	for name, tools := range l.Tools {
		for i, t := range tools {
			for _, version := range t.Specifiers {
				key := lockfileKey{tool: name, version: version}
				if !slices.Contains(index.positions[key], i) {
					index.positions[key] = append(index.positions[key], i)
				}
			}
		}
	}
	return index
}

func (index *LockfileIndex) Has(t model.Tool) bool {
	return index != nil && len(index.positions[keyOf(t)]) > 0
}

func keyOf(t model.Tool) lockfileKey {
	return lockfileKey{tool: model.ToolName(t.Name), version: t.Request()}
}
