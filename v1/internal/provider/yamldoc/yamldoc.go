// Package yamldoc reads the YAML nodes of a CI file for the provider models:
// it follows aliases and merge keys, tells a null from a string, and records
// the nodes a model leaves out.
package yamldoc

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// Problem is a node of a file that doesn't have the shape its provider's
// schema gives it. The model leaves the node out and parsing goes on.
type Problem struct {
	Line    int
	Message string
}

func (p Problem) String() string {
	return fmt.Sprintf("line %d: %s", p.Line, p.Message)
}

// Resolve returns the node an alias points to, and any other node as is.
func Resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// mergeKey is YAML's merge key: `<<: *anchor` or `<<: [*a, *b]` adds the
// keys of the mappings it names to the mapping that holds it.
const mergeKey = "<<"

// maxMergeDepth bounds the merge keys Value follows, so a mapping that
// merges itself ends.
const maxMergeDepth = 16

// Value returns the value of key in the mapping m, with an alias replaced
// by its anchor's node, or nil when m has no such key or its value is
// null. A key of m itself wins over one that a merge key brings, and among
// merged mappings the first one listed wins, as YAML defines it.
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

// isMerge reports whether the key k is a merge key.
func isMerge(k *yaml.Node) bool {
	return k.Tag == "!!merge" || (k.Tag == "" && k.Value == mergeKey)
}

// IsNull reports whether n is YAML's null: `~`, `null` or an empty value.
func IsNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null"
}

// Pairs calls yield with each key of the mapping m and its value, an alias
// replaced by its anchor's node: first the keys of m in file order, then the
// keys its merge keys bring that m doesn't have, with the same precedence as
// Value. A merged key comes with its own node, at its line in the mapping it
// comes from.
func Pairs(m *yaml.Node, yield func(key, value *yaml.Node)) {
	walk(m, map[string]bool{}, 0, func(k, v *yaml.Node) bool {
		yield(k, v)
		return true
	})
}

// walk calls yield with the pairs of m in the order Pairs gives, skipping a
// key already seen, until yield returns false. It returns false when yield
// stopped it. Merges nest at most maxMergeDepth deep, so a mapping that
// merges itself ends.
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
