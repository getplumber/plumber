package model

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const ComponentKind = "component"

var placeholder = regexp.MustCompile(`\$\[\[.*?\]\]|\$\{\w+\}|\$\w+`)

type IncludeEntry struct {
	Location  string
	Project   string
	Ref       string
	Integrity string

	Plumber IncludeEntryFacts
}

func PinnedVersion(ref string) (name, version string, ok bool) {
	if strings.Count(ref, "@") != 1 {
		return "", "", false
	}
	return strings.Cut(ref, "@")
}

func Kind(includeType string) string {
	if includeType == "file" {
		return "project"
	}
	return includeType
}

func NewIncludeEntry(kind, location, ref string) IncludeEntry {
	path := location
	if kind == ComponentKind {
		path, ref = componentPath(location)
	}
	names := []string{path}
	add := func(n string) {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	add(strings.TrimSuffix(strings.TrimSuffix(path, ".yml"), ".yaml"))
	add(location)
	if name, _, ok := PinnedVersion(ref); kind == "project" && ok {
		add(name)
	}
	return IncludeEntry{Location: location, Ref: ref, Plumber: IncludeEntryFacts{Kind: kind, Path: path, Names: names}}
}

func componentPath(location string) (path, version string) {
	if before, after, ok := strings.CutLast(location, "@"); ok {
		location, version = before, after
	}
	_, path, _ = strings.Cut(location, "/")
	return path, version
}

func (s Source) IncludeEntries() []IncludeEntry {
	var out []IncludeEntry
	for _, n := range s.entries() {
		for _, inc := range includeEntries(n) {
			inc.Plumber.File = s.File
			out = append(out, inc)
		}
	}
	return out
}

func (inc IncludeEntry) Address() string {
	if inc.Plumber.Kind == ComponentKind {
		source, _, _ := strings.CutLast(inc.Location, "@")
		return source
	}
	return inc.Location
}

func (inc IncludeEntry) WrittenAt(own []IncludeEntry) (file string, line int) {
	written := inc.writtenIn(own)
	if len(written) == 0 {
		return "", 0
	}
	return written[0].Plumber.File, written[0].Plumber.Line
}

func (inc IncludeEntry) IntegrityIn(all []IncludeEntry) string {
	found := ""
	for _, w := range inc.writtenIn(all) {
		if w.Integrity == "" {
			return ""
		}
		found = w.Integrity
	}
	return found
}

func (inc IncludeEntry) writtenIn(all []IncludeEntry) []IncludeEntry {
	path := strings.TrimPrefix(inc.Plumber.Path, "/")
	var same, variable []IncludeEntry
	for _, w := range all {
		written := strings.TrimPrefix(w.Plumber.Path, "/")
		switch {
		case w.Plumber.Kind != inc.Plumber.Kind || !sameRef(w.Ref, inc.Ref):
		case written == path && strings.EqualFold(w.Project, inc.Project):
			same = append(same, w)
		case resolvesTo(written, path) && resolvesTo(w.Project, inc.Project):
			variable = append(variable, w)
		}
	}
	if len(same) > 0 {
		return same
	}
	return variable
}

func resolvesTo(written, resolved string) bool {
	if !strings.Contains(written, "$") {
		return strings.EqualFold(written, resolved)
	}
	parts := placeholder.Split(written, -1)
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	return regexp.MustCompile(`(?i)^` + strings.Join(parts, `.*`) + `$`).MatchString(resolved)
}

func sameRef(written, resolved string) bool {
	return written == resolved || written == "" && resolved == "HEAD" || strings.Contains(written, "$")
}

func includeEntries(n *yaml.Node) []IncludeEntry {
	if n.Kind == yaml.ScalarNode {
		inc := NewIncludeEntry("local", n.Value, "")
		if strings.HasPrefix(n.Value, "https://") || strings.HasPrefix(n.Value, "http://") {
			inc = NewIncludeEntry("remote", n.Value, "")
		}
		inc.Plumber.Line = n.Line
		return []IncludeEntry{inc}
	}
	if inc, ok := oneFile(n); ok {
		return []IncludeEntry{inc}
	}
	return projectFiles(n)
}

func oneFile(n *yaml.Node) (inc IncludeEntry, ok bool) {
	for _, kind := range []string{"local", "remote", "template", ComponentKind} {
		if v := yamldoc.Value(n, kind); v != nil && v.Kind == yaml.ScalarNode {
			inc = NewIncludeEntry(kind, v.Value, "")
			inc.Plumber.Line = v.Line
			if integrity := yamldoc.Value(n, "integrity"); integrity != nil && kind == "remote" {
				inc.Integrity = integrity.Value
			}
			return inc, true
		}
	}
	return IncludeEntry{}, false
}

func projectFiles(n *yaml.Node) []IncludeEntry {
	project := yamldoc.Value(n, "project")
	if project == nil {
		return nil
	}
	var ref string
	var line int
	if r := yamldoc.Value(n, "ref"); r != nil {
		ref, line = r.Value, r.Line
	}
	files := []*yaml.Node{yamldoc.Value(n, "file")}
	if files[0] != nil && files[0].Kind == yaml.SequenceNode {
		files = files[0].Content
	}
	var out []IncludeEntry
	for _, f := range files {
		if f != nil && yamldoc.Resolve(f).Kind == yaml.ScalarNode {
			f = yamldoc.Resolve(f)
			inc := NewIncludeEntry("project", f.Value, ref)
			inc.Project, inc.Plumber.Line = project.Value, cmp.Or(line, f.Line)
			out = append(out, inc)
		}
	}
	return out
}
