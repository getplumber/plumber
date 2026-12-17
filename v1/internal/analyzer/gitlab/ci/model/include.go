package model

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func (s Source) Includes() []string {
	if s.root == nil || s.root.Kind != yaml.MappingNode {
		return nil
	}
	node := yamldoc.Value(s.root, "include")
	if node == nil {
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return entry(node)
	}
	var out []string
	for _, n := range node.Content {
		out = append(out, entry(yamldoc.Resolve(n))...)
	}
	return out
}

func entry(n *yaml.Node) []string {
	switch {
	case n.Kind == yaml.ScalarNode && !strings.HasPrefix(n.Value, "https://") && !strings.HasPrefix(n.Value, "http://"):
		return []string{local(n.Value)}
	case n.Kind != yaml.MappingNode:
		return []string{""}
	}
	if l := yamldoc.Value(n, "local"); l != nil && l.Kind == yaml.ScalarNode {
		return []string{local(l.Value)}
	}
	if f := yamldoc.Value(n, "file"); f != nil && f.Kind == yaml.SequenceNode && len(f.Content) > 0 {
		return make([]string, len(f.Content))
	}
	return []string{""}
}

func local(path string) string {
	if strings.Contains(path, "$") {
		return ""
	}
	return strings.TrimPrefix(path, "/")
}
