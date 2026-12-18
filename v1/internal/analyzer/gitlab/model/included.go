package model

import (
	"cmp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Included struct {
	Kind         string `json:"kind"`
	Location     string `json:"location"`
	Path         string `json:"path"`
	AltPath      string `json:"alt_path,omitempty"`
	TemplatePath string `json:"template_path,omitempty"`
	Ref          string `json:"ref,omitempty"`
	File         string `json:"file,omitempty"`
	Line         int    `json:"line,omitempty"`
	Collides     bool   `json:"collides,omitempty"`
}

func Kind(includeType string) string {
	if includeType == "file" {
		return "project"
	}
	return includeType
}

func NewIncluded(kind, location, ref string) Included {
	inc := Included{Kind: kind, Location: location, Path: cleanPath(location), Ref: ref}
	if _, version, ok := strings.CutLast(location, "@"); kind == "component" && ok {
		inc.Ref = version
	}
	if alt := strings.TrimSuffix(strings.TrimSuffix(inc.Path, ".yml"), ".yaml"); alt != inc.Path {
		inc.AltPath = alt
	}
	if name, _, ok := strings.Cut(ref, "@"); kind == "project" && ok && strings.Count(ref, "@") == 1 {
		inc.TemplatePath = name
	}
	return inc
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
		for _, inc := range included(n) {
			inc.File = s.File
			if inc.Line == 0 {
				inc.Line = n.Line
			}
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
