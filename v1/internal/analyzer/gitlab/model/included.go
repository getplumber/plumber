package model

import (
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
}

func Kind(includeType string) string {
	if includeType == "file" {
		return "project"
	}
	return includeType
}

func NewIncluded(kind, location, ref string) Included {
	path := cleanPath(location)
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
	return Included{Kind: kind, Location: location, Path: path, Names: names}
}

func cleanPath(location string) string {
	if before, _, ok := strings.CutLast(location, "@"); ok {
		location = before
	}
	for _, server := range []string{"$CI_SERVER_FQDN/", "${CI_SERVER_FQDN}/", "$CI_SERVER_HOST/", "${CI_SERVER_HOST}/"} {
		location = strings.TrimPrefix(location, server)
	}
	if host, rest, ok := strings.Cut(location, "/"); ok && strings.Contains(host, ".") {
		return rest
	}
	return location
}

func (s Source) Included() []Included {
	var out []Included
	for _, n := range s.entries() {
		out = append(out, included(n)...)
	}
	return out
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
			return []Included{NewIncluded(kind, v.Value, "")}
		}
	}
	if yamldoc.Value(n, "project") == nil {
		return nil
	}
	var ref string
	if r := yamldoc.Value(n, "ref"); r != nil {
		ref = r.Value
	}
	files := []*yaml.Node{yamldoc.Value(n, "file")}
	if files[0] != nil && files[0].Kind == yaml.SequenceNode {
		files = files[0].Content
	}
	var out []Included
	for _, f := range files {
		if f != nil && yamldoc.Resolve(f).Kind == yaml.ScalarNode {
			f = yamldoc.Resolve(f)
			out = append(out, NewIncluded("project", f.Value, ref))
		}
	}
	return out
}
