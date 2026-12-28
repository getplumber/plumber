package model

import (
	"cmp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

const ComponentKind = "component"

type Included struct {
	Location string
	Project  string
	Ref      string

	Plumber IncludedFacts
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

func NewIncluded(kind, location, ref string) Included {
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
	return Included{Location: location, Ref: ref, Plumber: IncludedFacts{Kind: kind, Path: path, Names: names}}
}

func componentPath(location string) (path, version string) {
	if before, after, ok := strings.CutLast(location, "@"); ok {
		location, version = before, after
	}
	_, path, _ = strings.Cut(location, "/")
	return path, version
}

func (s Source) Included() []Included {
	var out []Included
	for _, n := range s.entries() {
		for _, inc := range included(n) {
			inc.Plumber.File = s.File
			out = append(out, inc)
		}
	}
	return out
}

func (inc Included) Source() string {
	if inc.Plumber.Kind == ComponentKind {
		source, _, _ := strings.CutLast(inc.Location, "@")
		return source
	}
	return inc.Location
}

func (inc Included) Entry(own []Included) (file string, line int) {
	path := strings.TrimPrefix(inc.Plumber.Path, "/")
	i := slices.IndexFunc(own, func(o Included) bool {
		return o.Plumber.Kind == inc.Plumber.Kind && strings.TrimPrefix(o.Plumber.Path, "/") == path &&
			strings.EqualFold(o.Project, inc.Project) && sameRef(o.Ref, inc.Ref)
	})
	if i < 0 {
		return "", 0
	}
	return own[i].Plumber.File, own[i].Plumber.Line
}

func sameRef(written, resolved string) bool {
	return written == resolved || written == "" && resolved == "HEAD" || strings.Contains(written, "$")
}

func included(n *yaml.Node) []Included {
	if n.Kind == yaml.ScalarNode {
		inc := NewIncluded("local", n.Value, "")
		if strings.HasPrefix(n.Value, "https://") || strings.HasPrefix(n.Value, "http://") {
			inc = NewIncluded("remote", n.Value, "")
		}
		inc.Plumber.Line = n.Line
		return []Included{inc}
	}
	for _, kind := range []string{"local", "remote", "template", ComponentKind} {
		if v := yamldoc.Value(n, kind); v != nil && v.Kind == yaml.ScalarNode {
			inc := NewIncluded(kind, v.Value, "")
			inc.Plumber.Line = v.Line
			return []Included{inc}
		}
	}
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
	var out []Included
	for _, f := range files {
		if f != nil && yamldoc.Resolve(f).Kind == yaml.ScalarNode {
			f = yamldoc.Resolve(f)
			inc := NewIncluded("project", f.Value, ref)
			inc.Project, inc.Plumber.Line = project.Value, cmp.Or(line, f.Line)
			out = append(out, inc)
		}
	}
	return out
}
