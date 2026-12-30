package yamldoc

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func parse(t *testing.T, src string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return Resolve(doc.Content[0])
}

func selfMerging() *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode}
	m.Content = []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!merge", Value: "<<"}, m}
	return m
}

func nestedMerges(levels int) string {
	var b strings.Builder
	b.WriteString("l0: &l0 {k: a}\n")
	for i := range levels {
		fmt.Fprintf(&b, "l%d: &l%d {<<: [*l%d, *l%d]}\n", i+1, i+1, i, i)
	}
	fmt.Fprintf(&b, "m: *l%d\n", levels)
	return b.String()
}

func TestProblemString(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name    string
		problem Problem
		want    want
	}{
		{name: "line and message", problem: Problem{Line: 3, Message: "m"}, want: want{text: "line 3: m"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.problem.String())
		})
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	scalar := &yaml.Node{Kind: yaml.ScalarNode, Value: "a"}
	alias := &yaml.Node{Kind: yaml.AliasNode, Alias: scalar}
	type want struct {
		node *yaml.Node
	}
	tests := []struct {
		name string
		node *yaml.Node
		want want
	}{
		{name: "not an alias", node: scalar, want: want{node: scalar}},
		{name: "alias", node: alias, want: want{node: scalar}},
		{name: "alias of an alias", node: &yaml.Node{Kind: yaml.AliasNode, Alias: alias}, want: want{node: scalar}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Same(t, tt.want.node, Resolve(tt.node))
		})
	}
}

func TestValue(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
	}
	tests := []struct {
		name string
		src  string
		node *yaml.Node
		want want
	}{
		{name: "own key", src: "k: a\n", want: want{value: "a"}},
		{name: "alias", src: "x: &x a\nk: *x\n", want: want{value: "a"}},
		{name: "merged", src: "x: &x {k: a}\nm:\n  <<: *x\n", want: want{value: "a"}},
		{name: "own wins over merged", src: "x: &x {k: a}\nm:\n  <<: *x\n  k: b\n", want: want{value: "b"}},
		{name: "first merged wins", src: "x: &x {k: a}\ny: &y {k: b}\nm:\n  <<: [*x, *y]\n", want: want{value: "a"}},
		{name: "nested merge", src: "x: &x {k: a}\ny: &y {<<: *x}\nm:\n  <<: *y\n", want: want{value: "a"}},
		{name: "nested merges of the same mappings", src: nestedMerges(30), want: want{value: "a"}},
		{name: "missing under nested merges", src: strings.Replace(nestedMerges(30), "k: a", "j: a", 1)},
		{name: "missing", src: "m: {j: a}\n"},
		{name: "null tilde", src: "m: {k: ~}\n"},
		{name: "null word", src: "m: {k: null}\n"},
		{name: "null empty", src: "m:\n  k:\n"},
		{name: "quoted null is a string", src: "k: \"null\"\n", want: want{value: "null"}},
		{name: "not a mapping", src: "m: [k]\n"},
		{name: "mapping that merges itself", node: selfMerging()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := tt.node
			if m == nil {
				root := parse(t, tt.src)
				if m = Value(root, "m"); m == nil {
					m = root
				}
			}
			got := Value(m, "k")
			if tt.want.value == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.want.value, got.Value)
		})
	}
}

func TestEntry(t *testing.T) {
	t.Parallel()
	type want struct {
		line  int
		value string
	}
	tests := []struct {
		name string
		src  string
		want want
	}{
		{name: "the key's line, not the value's", src: "k:\n\n  a\n", want: want{line: 1, value: "a"}},
		{name: "a null value is kept", src: "j: a\nk: ~\n", want: want{line: 2, value: "~"}},
		{name: "missing", src: "j: a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			if key, value := Entry(parse(t, tt.src), "k"); key != nil {
				got = want{line: key.Line, value: value.Value}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestIsNull(t *testing.T) {
	t.Parallel()
	type want struct {
		null bool
	}
	tests := []struct {
		name string
		src  string
		want want
	}{
		{name: "tilde", src: "k: ~\n", want: want{null: true}},
		{name: "word", src: "k: null\n", want: want{null: true}},
		{name: "empty", src: "k:\n", want: want{null: true}},
		{name: "quoted null", src: "k: \"null\"\n"},
		{name: "string", src: "k: a\n"},
		{name: "empty string", src: "k: \"\"\n"},
		{name: "mapping", src: "k: {}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := parse(t, tt.src)
			assert.Equal(t, tt.want.null, IsNull(m.Content[1]))
		})
	}
}

func TestPairs(t *testing.T) {
	t.Parallel()
	type want struct {
		pairs []string
	}
	tests := []struct {
		name string
		src  string
		want want
	}{
		{
			name: "aliases resolved, merged keys after the own ones",
			src:  "x: &x {a: 1}\nb: *x\n<<: *x\n",
			want: want{pairs: []string{"x:!!map", "b:!!map", "a:!!int"}},
		},
		{
			name: "own key wins over a merged one",
			src:  ".t: &t {a: s, c: 1}\n<<: *t\na: 2\n",
			want: want{pairs: []string{".t:!!map", "a:!!int", "c:!!int"}},
		},
		{
			name: "first merged mapping wins",
			src:  "p: &p {a: 1}\nq: &q {a: s, b: s}\n<<: [*p, *q]\n",
			want: want{pairs: []string{"p:!!map", "q:!!map", "a:!!int", "b:!!str"}},
		},
		{
			name: "merge inside a merged mapping",
			src:  "p: &p {a: 1}\nq: &q {<<: *p, b: 2}\n<<: *q\n",
			want: want{pairs: []string{"p:!!map", "q:!!map", "b:!!int", "a:!!int"}},
		},
		{
			name: "<< tagged !!str is a plain key",
			src:  "p: &p {a: 1}\n? !!str <<\n: *p\n",
			want: want{pairs: []string{"p:!!map", "<<:!!map"}},
		},
		{name: "merge of a scalar adds nothing", src: "a: 1\n<<: s\n", want: want{pairs: []string{"a:!!int"}}},
		{name: "in the order of the document", src: "b: 1\na: s\n", want: want{pairs: []string{"b:!!int", "a:!!str"}}},
		{name: "empty mapping", src: "{}\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			Pairs(parse(t, tt.src), func(k, v *yaml.Node) {
				got = append(got, k.Value+":"+v.ShortTag())
			})
			assert.Equal(t, tt.want.pairs, got)
		})
	}
}
