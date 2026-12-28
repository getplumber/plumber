package mise

import (
	"fmt"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type pairing struct {
	Path     string          `json:"path"`
	Lockfile pairedLockfile  `json:"lockfile"`
	Settings []lockfileSetBy `json:"settings"`
}

type pairedLockfile struct {
	Path  string `json:"path"`
	Known bool   `json:"known"`
}

type lockfileSetBy struct {
	Path     string `json:"path"`
	Lockfile bool   `json:"lockfile"`
	Line     int    `json:"line"`
}

func pair(doc *document.Document, c *document.Config) pairing {
	l := pairedLockfile{Path: c.Lockfile.Path, Known: c.Lockfile.Known}
	for _, f := range doc.Unread {
		l.Known = l.Known && f.Path != l.Path
	}
	out := pairing{Path: c.Plumber.Path, Lockfile: l, Settings: []lockfileSetBy{}}
	for _, by := range c.Lockfile.SetBy {
		out.Settings = append(out.Settings, lockfileSetBy{Path: by.Plumber.Path, Lockfile: *by.Settings.Lockfile, Line: by.Settings.Plumber.LockfileLine})
	}
	return out
}

type request struct {
	tool    string
	version string
}

type match struct {
	at    []int
	entry string
}

type matcher[E any] struct {
	tools   map[string][]model.LockfileTool
	matches map[request]*match
	names   map[string]string
	build   func(name string, found []model.LockfileTool) E
	entries map[string]E
}

func newMatcher[E any](l *model.Lockfile, build func(name string, found []model.LockfileTool) E) *matcher[E] {
	m := &matcher[E]{tools: l.Tools, matches: map[request]*match{}, names: map[string]string{}, build: build, entries: map[string]E{}}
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

func (m *matcher[E]) entry(t model.Tool) string {
	if m == nil {
		return ""
	}
	r := request{tool: model.ToolName(t.Name), version: t.Request()}
	found := m.matches[r]
	if found == nil {
		return ""
	}
	if found.entry == "" {
		found.entry = m.add(r, found.at)
	}
	return found.entry
}

func (m *matcher[E]) add(r request, at []int) string {
	same := fmt.Sprint(r.tool, at)
	if name, ok := m.names[same]; ok {
		return name
	}
	name := r.tool + " " + r.version
	var found []model.LockfileTool
	for _, i := range at {
		found = append(found, m.tools[r.tool][i])
	}
	m.names[same], m.entries[name] = name, m.build(r.tool, found)
	return name
}

func list(values []string) []string {
	return append([]string{}, values...)
}
