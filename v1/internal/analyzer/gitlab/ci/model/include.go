package model

import (
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type Include struct {
	Local string
}

func Includes(data []byte) []Include {
	doc, ok, err := root(data)
	if err != nil || !ok || doc.Kind != yaml.MappingNode {
		return nil
	}
	node := yamldoc.Value(doc, "include")
	if node == nil {
		return nil
	}
	if node.Kind != yaml.SequenceNode {
		return entry(node)
	}
	var out []Include
	for _, n := range node.Content {
		out = append(out, entry(yamldoc.Resolve(n))...)
	}
	return out
}

func entry(n *yaml.Node) []Include {
	switch {
	case n.Kind == yaml.ScalarNode && !strings.HasPrefix(n.Value, "https://") && !strings.HasPrefix(n.Value, "http://"):
		return []Include{local(n.Value)}
	case n.Kind != yaml.MappingNode:
		return []Include{{}}
	}
	if l := yamldoc.Value(n, "local"); l != nil && l.Kind == yaml.ScalarNode {
		return []Include{local(l.Value)}
	}
	if f := yamldoc.Value(n, "file"); f != nil && f.Kind == yaml.SequenceNode && len(f.Content) > 0 {
		return make([]Include, len(f.Content))
	}
	return []Include{{}}
}

func local(path string) Include {
	if strings.Contains(path, "$") {
		return Include{}
	}
	return Include{Local: strings.TrimPrefix(path, "/")}
}
