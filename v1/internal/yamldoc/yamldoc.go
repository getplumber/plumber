package yamldoc

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

type Problem struct {
	Line    int
	Message string
}

func (p Problem) String() string {
	return fmt.Sprintf("line %d: %s", p.Line, p.Message)
}

func Resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

const mergeKey = "<<"

const maxMergeDepth = 16

func Value(m *yaml.Node, key string) *yaml.Node {
	var out *yaml.Node
	walk(m, map[string]bool{}, 0, func(k, v *yaml.Node) bool {
		if k.Value != key {
			return true
		}
		if !IsNull(v) {
			out = v
		}
		return false
	})
	return out
}

func isMerge(k *yaml.Node) bool {
	return k.Tag == "!!merge" || (k.Tag == "" && k.Value == mergeKey)
}

func IsNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

func Pairs(m *yaml.Node, yield func(key, value *yaml.Node)) {
	walk(m, map[string]bool{}, 0, func(k, v *yaml.Node) bool {
		yield(k, v)
		return true
	})
}

func walk(m *yaml.Node, seen map[string]bool, depth int, yield func(key, value *yaml.Node) bool) bool {
	if m.Kind != yaml.MappingNode || depth > maxMergeDepth {
		return true
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], Resolve(m.Content[i+1])
		switch {
		case isMerge(k):
			if v.Kind == yaml.SequenceNode {
				merges = append(merges, v.Content...)
			} else {
				merges = append(merges, v)
			}
		case !seen[k.Value]:
			seen[k.Value] = true
			if !yield(k, v) {
				return false
			}
		}
	}
	for _, merged := range merges {
		if !walk(Resolve(merged), seen, depth+1, yield) {
			return false
		}
	}
	return true
}
