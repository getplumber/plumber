package capability

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func Calls(text string) (calls []string, parsed bool) {
	commands, parsed := Commands(text, "")
	for _, c := range commands {
		calls = append(calls, c.Text)
	}
	return calls, parsed
}

type caller struct {
	parser   *syntax.Parser
	depth    int
	folder   string
	commands []Command
}

func (c *caller) read(src string) bool {
	f, err := c.parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	var folders []string
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if last := folders[len(folders)-1]; last != "" {
				c.folder = last
			}
			folders = folders[:len(folders)-1]
			return true
		}
		before := ""
		if childShell(n) {
			before = c.folder
		}
		folders = append(folders, before)
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := values(src, call.Args)
		c.commands = append(c.commands, c.command(src, call.Args, strings.Join(words, " ")))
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
		folder := c.folder
		c.depth++
		c.read(src)
		c.depth--
		c.folder = folder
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
