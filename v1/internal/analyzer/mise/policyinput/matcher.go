package policyinput

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type request struct {
	tool    string
	version string
}

type match struct {
	at    []int
	entry string
}

type Matcher[E any] struct {
	tools   map[string][]model.LockfileTool
	matches map[request]*match
	names   map[string]string
	build   func(name string, found []model.LockfileTool) E
	Entries map[string]E
}

func NewMatcher[E any](l *model.Lockfile, build func(name string, found []model.LockfileTool) E) *Matcher[E] {
	m := &Matcher[E]{tools: l.Tools, matches: map[request]*match{}, names: map[string]string{}, build: build, Entries: map[string]E{}}
	for name, tools := range l.Tools {
		for i, t := range tools {
			for _, version := range t.Specifiers {
				r := request{tool: name, version: version}
				found := m.matches[r]
				if found == nil {
					found = &match{}
					m.matches[r] = found
				}
				if !slices.Contains(found.at[max(0, len(found.at)-1):], i) {
					found.at = append(found.at, i)
				}
			}
		}
	}
	return m
}

func (m *Matcher[E]) Has(t model.Tool) bool {
	return m != nil && m.matches[requestOf(t)] != nil
}

func requestOf(t model.Tool) request {
	return request{tool: model.ToolName(t.Name), version: t.Request()}
}

func (m *Matcher[E]) Entry(t model.Tool) string {
	if m == nil {
		return ""
	}
	r := requestOf(t)
	found := m.matches[r]
	if found == nil {
		return ""
	}
	if found.entry == "" {
		found.entry = m.add(r, found.at)
	}
	return found.entry
}

func (m *Matcher[E]) add(r request, at []int) string {
	same := fmt.Sprint(r.tool, at)
	if name, ok := m.names[same]; ok {
		return name
	}
	name := r.tool + " " + r.version
	var found []model.LockfileTool
	for _, i := range at {
		found = append(found, m.tools[r.tool][i])
	}
	m.names[same], m.Entries[name] = name, m.build(r.tool, found)
	return name
}
