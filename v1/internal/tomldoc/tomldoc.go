// Package tomldoc decodes TOML and keeps the line of every key.
package tomldoc

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

const maxKey = 1 << 10

type Document struct {
	Values map[string]any
	root   *node
}

type node struct {
	line     int
	items    int
	children map[string]*node
}

func Parse(data []byte) (*Document, error) {
	data = bytes.TrimPrefix(data, []byte("\ufeff"))
	d := &Document{root: &node{}}
	if err := toml.Unmarshal(data, &d.Values); err != nil {
		return nil, syntaxError(err)
	}
	r := reader{breaks: lineBreaks(data)}
	r.parser.Reset(data)
	r.read(d.root)
	if r.longKey > 0 {
		return nil, fmt.Errorf("line %d: a key is longer than %d bytes", r.longKey, maxKey)
	}
	return d, r.parser.Error()
}

func syntaxError(err error) error {
	if decode, ok := errors.AsType[*toml.DecodeError](err); ok {
		line, _ := decode.Position()
		return fmt.Errorf("line %d: %w", line, err)
	}
	return err
}

func (d *Document) Line(path ...string) int {
	n := d.root
	for _, key := range path {
		if n = n.children[key]; n == nil {
			return 0
		}
	}
	return n.line
}

func (n *node) child(key string, line int) *node {
	if c := n.children[key]; c != nil {
		return c
	}
	if n.children == nil {
		n.children = map[string]*node{}
	}
	c := &node{line: line}
	n.children[key] = c
	return c
}

func lineBreaks(data []byte) []int {
	var out []int
	for i, b := range data {
		if b == '\n' {
			out = append(out, i)
		}
	}
	return out
}

type reader struct {
	parser  unstable.Parser
	breaks  []int
	longKey int
}

func (r *reader) read(root *node) {
	table := root
	for r.parser.NextExpression() {
		expression := r.parser.Expression()
		switch expression.Kind {
		case unstable.Table:
			table = r.header(root, expression, false)
		case unstable.ArrayTable:
			table = r.header(root, expression, true)
		case unstable.KeyValue:
			r.keyValue(table, expression)
		default:
		}
	}
}

func (r *reader) header(n *node, expression *unstable.Node, array bool) *node {
	keys := expression.Key()
	for keys.Next() {
		n = r.key(keys.Node(), n)
		line := r.line(keys.Node(), n)
		if array && keys.IsLast() {
			n.items++
		}
		if n.items > 0 {
			n = n.child(strconv.Itoa(n.items-1), line)
		}
	}
	return n
}

func (r *reader) keyValue(n *node, expression *unstable.Node) {
	keys := expression.Key()
	for keys.Next() {
		n = r.key(keys.Node(), n)
	}
	r.value(n, expression.Value())
}

func (r *reader) value(n *node, value *unstable.Node) {
	children := value.Children()
	switch value.Kind {
	case unstable.InlineTable:
		for children.Next() {
			r.keyValue(n, children.Node())
		}
	case unstable.Array:
		for i := 0; children.Next(); i++ {
			r.value(n.child(strconv.Itoa(i), r.line(children.Node(), n)), children.Node())
		}
	default:
	}
}

func (r *reader) key(at *unstable.Node, parent *node) *node {
	line := r.line(at, parent)
	if len(at.Data) > maxKey && r.longKey == 0 {
		r.longKey = line
	}
	return parent.child(string(at.Data), line)
}

func (r *reader) line(at *unstable.Node, parent *node) int {
	if at.Raw.Length == 0 {
		return parent.line
	}
	before, _ := slices.BinarySearch(r.breaks, int(at.Raw.Offset))
	return before + 1
}
