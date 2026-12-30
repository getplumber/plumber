package yamldoc

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

const (
	maxCopies     = 200000
	maxCopiedText = 10 << 20
)

const aliasInItself = "an alias is inside the value it repeats, so it reads as null"

var ErrTooManyCopies = errors.New("its aliases copy more than 200000 values or 10 MB of text")

type Copies struct {
	Values int
	Text   int
}

func (c Copies) Plus(o Copies) Copies {
	return Copies{Values: c.Values + o.Values, Text: c.Text + o.Text}
}

func (c Copies) Over(limit Copies) bool {
	return c.Values > limit.Values || c.Text > limit.Text
}

func (c Copies) TooMany() bool {
	return c.Over(Copies{Values: maxCopies, Text: maxCopiedText})
}

func Size(n *yaml.Node) Copies {
	n = Resolve(n)
	size := Copies{Values: 1, Text: len(n.Value)}
	for _, child := range n.Content {
		size = size.Plus(Size(child))
	}
	return size
}

type aliasReader struct {
	anchors map[*yaml.Node]Copies
	copied  Copies
	loops   []Problem
	over    int
}

func CheckAliases(root *yaml.Node) (copied Copies, loops []Problem, err error) {
	r := &aliasReader{anchors: map[*yaml.Node]Copies{}}
	r.measure(root)
	if r.over > 0 {
		return r.copied, nil, fmt.Errorf("line %d: %w", r.over, ErrTooManyCopies)
	}
	return r.copied, r.loops, nil
}

func (r *aliasReader) measure(n *yaml.Node) Copies {
	if n.Kind == yaml.AliasNode {
		return r.alias(n)
	}
	size := Copies{Values: 1, Text: len(n.Value)}
	for _, child := range n.Content {
		size = size.Plus(r.measure(child))
	}
	if n.Anchor != "" {
		r.anchors[n] = size
	}
	return size
}

func (r *aliasReader) alias(n *yaml.Node) Copies {
	size, whole := r.anchors[n.Alias]
	if !whole {
		if len(r.loops) == 0 {
			r.loops = []Problem{{Line: n.Line, Message: aliasInItself}}
		}
		*n = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Line: n.Line, Column: n.Column}
		return Copies{Values: 1}
	}
	if r.over > 0 {
		return Copies{}
	}
	r.copied = r.copied.Plus(size)
	if r.copied.TooMany() {
		r.over = n.Line
	}
	return size
}
