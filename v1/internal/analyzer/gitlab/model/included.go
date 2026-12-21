package model

import (
	"cmp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Included struct {
	Kind     string
	Location string
	Path     string
	Names    []string
	Project  string
	Ref      string
	File     string
	Line     int
	Branch   bool
	Tag      bool
}

func Kind(includeType string) string {
	if includeType == "file" {
		return "project"
	}
	return includeType
}

func NewIncluded(kind, location, ref string) Included {
	path := location
	if kind == "component" {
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
	if name, _, ok := strings.Cut(ref, "@"); kind == "project" && ok && strings.Count(ref, "@") == 1 {
		add(name)
	}
	return Included{Kind: kind, Location: location, Path: path, Names: names, Ref: ref}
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
			inc.File = s.File
			out = append(out, inc)
		}
	}
	return out
}

func (inc Included) Entry(own []Included) (file string, line int) {
	path := strings.TrimPrefix(inc.Path, "/")
	i := slices.IndexFunc(own, func(o Included) bool {
		return o.Kind == inc.Kind && strings.TrimPrefix(o.Path, "/") == path &&
			strings.EqualFold(o.Project, inc.Project) && o.Ref == inc.Ref
	})
	if i < 0 {
		return "", 0
	}
	return own[i].File, own[i].Line
}

func included(n *yaml.Node) []Included {
	if n.Kind == yaml.ScalarNode {
		inc := NewIncluded("local", n.Value, "")
		if strings.HasPrefix(n.Value, "https://") || strings.HasPrefix(n.Value, "http://") {
			inc = NewIncluded("remote", n.Value, "")
		}
		inc.Line = n.Line
		return []Included{inc}
	}
	for _, kind := range []string{"local", "remote", "template", "component"} {
		if v := yamldoc.Value(n, kind); v != nil && v.Kind == yaml.ScalarNode {
			inc := NewIncluded(kind, v.Value, "")
			inc.Line = v.Line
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
			inc.Project, inc.Line = project.Value, cmp.Or(line, f.Line)
			out = append(out, inc)
		}
	}
	return out
}
