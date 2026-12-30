// Package shell reads the scripts of a CI job: its commands, the images it runs and the scripts it calls.
package shell

import (
	"maps"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func Calls(text string) (calls []string, parsed bool) {
	commands, _, parsed := Commands(text, Shell{})
	for _, c := range commands {
		calls = append(calls, c.Text)
	}
	return calls, parsed
}

type caller struct {
	Shell

	parser   *syntax.Parser
	depth    int
	commands []Command
}

func (c *caller) read(src string) bool {
	f, err := c.parser.Parse(strings.NewReader(src), "")
	if err != nil {
		return false
	}
	var shells []*Shell
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if outer := shells[len(shells)-1]; outer != nil {
				c.Shell = *outer
			}
			shells = shells[:len(shells)-1]
			return true
		}
		var outer *Shell
		if childShell(n) {
			outer = &Shell{Folder: c.Folder, Env: c.Env}
		}
		shells = append(shells, outer)
		if d, ok := n.(*syntax.DeclClause); ok && d.Variant.Value == "export" {
			c.Env = c.with(src, d.Args)
		}
		stmt, ok := n.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		words := values(src, call.Args)
		if words[0] == "unset" {
			c.Env = maps.Clone(c.Env)
			maps.DeleteFunc(c.Env, func(name, _ string) bool { return slices.Contains(words, name) })
		}
		command := c.command(src, call.Args, strings.Join(words, " "), c.with(src, call.Assigns))
		c.commands = append(c.commands, command)
		if script, ok := inlineScript(src, call.Args, words); ok {
			c.nested(script, command.Env)
		}
		if readsScript(words) {
			for _, r := range stmt.Redirs {
				if r.Hdoc != nil {
					end, _ := literal(r.Word)
					c.nested(strings.TrimSuffix(source(src, r.Hdoc), end), command.Env)
				}
			}
		}
		return true
	})
	return true
}

func (c *caller) with(src string, assigns []*syntax.Assign) map[string]string {
	env := c.Env
	for _, a := range assigns {
		if a.Name != nil && a.Value != nil {
			env = set(env, a.Name.Value, plain(src, a.Value))
		}
	}
	return env
}

func set(env map[string]string, name, value string) map[string]string {
	out := map[string]string{name: value}
	for other, v := range env {
		if other != name {
			out[other] = v
		}
	}
	return out
}

func (c *caller) nested(src string, env map[string]string) {
	if c.depth < maxNesting {
		outer := c.Shell
		c.Env = env
		c.depth++
		c.read(src)
		c.depth--
		c.Shell = outer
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
