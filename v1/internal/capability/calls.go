package capability

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func Calls(text string) (calls []string, parsed bool) {
	c := caller{parser: syntax.NewParser()}
	parsed = c.read(strings.ReplaceAll(text, "\r\n", "\n"))
	return c.calls, parsed
}

type caller struct {
	parser *syntax.Parser
	depth  int
	calls  []string
}

func (c *caller) read(src string) bool {
	f, err := c.parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	syntax.Walk(f, func(n syntax.Node) bool {
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := values(src, call.Args)
		c.calls = append(c.calls, strings.Join(words, " "))
		if script, ok := inlineScript(src, call.Args, words); ok {
			c.nested(script)
		}
		if readsScript(words) {
			for _, r := range stmt.Redirs {
				if r.Hdoc != nil {
					end, _ := literal(r.Word)
					c.nested(strings.TrimSuffix(source(src, r.Hdoc), end))
				}
			}
		}
		return true
	})
	return true
}

func (c *caller) nested(src string) {
	if c.depth < maxNesting {
		c.depth++
		c.read(src)
		c.depth--
	}
}

func readsScript(words []string) bool {
	i := program(words)
	if !shell(words[i]) {
		return false
	}
	args := words[i+1:]
	operand, inline, _ := shellArgs(args)
	return !inline && (operand == "" || slices.Contains(args, "-s"))
}
