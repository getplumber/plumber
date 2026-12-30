package shell

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"mvdan.cc/sh/v3/syntax"
)

func TestWalk(t *testing.T) {
	t.Parallel()
	type want struct {
		seen   []string
		parsed bool
	}
	tests := []struct {
		name string
		text string
		want want
	}{
		{name: "one shell keeps its state", text: "a; b", want: want{seen: []string{"a", "ab"}, parsed: true}},
		{name: "a child shell gives it back", text: "a; (b); c", want: want{seen: []string{"a", "ab", "ac"}, parsed: true}},
		{name: "so does a pipe", text: "a | b; c", want: want{seen: []string{"a", "ab", "c"}, parsed: true}},
		{name: "not a script", text: "if ("},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			state := ""
			got.parsed = walk(&walker{parser: syntax.NewParser()}, tt.text, &state, func(n syntax.Node) {
				if call, ok := n.(*syntax.CallExpr); ok {
					state += call.Args[0].Lit()
					got.seen = append(got.seen, state)
				}
			})
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNest(t *testing.T) {
	t.Parallel()
	w, state, deepest := &walker{}, "outer", 0
	var read func()
	read = func() {
		state = "inner"
		deepest = w.depth
		nest(w, &state, read)
	}
	nest(w, &state, read)
	assert.Equal(t, maxNesting, deepest)
	assert.Equal(t, "outer", state)
	assert.Zero(t, w.depth)
}

func TestChildShell(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		node syntax.Node
		want bool
	}{
		{name: "a subshell", node: &syntax.Subshell{}, want: true},
		{name: "a substitution", node: &syntax.CmdSubst{}, want: true},
		{name: "a pipe", node: &syntax.BinaryCmd{Op: syntax.Pipe}, want: true},
		{name: "and", node: &syntax.BinaryCmd{Op: syntax.AndStmt}},
		{name: "a block", node: &syntax.Block{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, childShell(tt.node))
		})
	}
}
