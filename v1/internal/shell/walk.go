package shell

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxNesting = 8

type walker struct {
	parser *syntax.Parser
	depth  int
}

func walk[Scope any](w *walker, src string, scope *Scope, visit func(syntax.Node)) (parsed bool) {
	f, err := w.parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	var outer []*Scope
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if saved := outer[len(outer)-1]; saved != nil {
				*scope = *saved
			}
			outer = outer[:len(outer)-1]
			return true
		}
		var saved *Scope
		if childShell(n) {
			saved = new(*scope)
		}
		outer = append(outer, saved)
		visit(n)
		return true
	})
	return true
}

func nest[Scope any](w *walker, scope *Scope, read func()) {
	if w.depth >= maxNesting {
		return
	}
	outer := *scope
	w.depth++
	read()
	w.depth--
	*scope = outer
}

func childShell(n syntax.Node) bool {
	switch n := n.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
		return true
	case *syntax.BinaryCmd:
		return n.Op == syntax.Pipe || n.Op == syntax.PipeAll
	}
	return false
}
