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
	Ref      string
	File     string
	Line     int
	Collides bool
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
		path = componentPath(location)
		if _, version, ok := strings.CutLast(location, "@"); ok {
			ref = version
		}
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

func componentPath(location string) string {
	if before, _, ok := strings.CutLast(location, "@"); ok {
		location = before
	}
	_, path, _ := strings.Cut(location, "/")
	return path
}

func (s Source) Included() []Included {
	var out []Included
	for _, n := range s.entries() {
		for _, inc := range included(n) {
			inc.File = s.File
			inc.Line = cmp.Or(inc.Line, n.Line)
			out = append(out, inc)
		}
	}
	return out
}

func (inc Included) Entry(own []Included) (file string, line int) {
	path := strings.TrimPrefix(inc.Path, "/")
	i := slices.IndexFunc(own, func(o Included) bool {
		return o.Kind == inc.Kind && strings.TrimPrefix(o.Path, "/") == path
	})
	if i < 0 {
		return "", 0
	}
	return own[i].File, own[i].Line
}

func included(n *yaml.Node) []Included {
	if n.Kind == yaml.ScalarNode {
		if strings.HasPrefix(n.Value, "https://") || strings.HasPrefix(n.Value, "http://") {
			return []Included{NewIncluded("remote", n.Value, "")}
		}
		return []Included{NewIncluded("local", n.Value, "")}
	}
	for _, kind := range []string{"local", "remote", "template", "component"} {
		if v := yamldoc.Value(n, kind); v != nil && v.Kind == yaml.ScalarNode {
			inc := NewIncluded(kind, v.Value, "")
			inc.Line = v.Line
			return []Included{inc}
		}
	}
	if yamldoc.Value(n, "project") == nil {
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
			inc.Line = cmp.Or(line, f.Line)
			out = append(out, inc)
		}
	}
	return out
}
