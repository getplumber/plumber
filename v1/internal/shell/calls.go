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
	walker

	commands []Command
}

func (c *caller) read(src string) (parsed bool) {
	return walk(&c.walker, src, &c.Shell, func(n syntax.Node) {
		switch n := n.(type) {
		case *syntax.DeclClause:
			if n.Variant.Value == "export" {
				c.Env = c.with(src, n.Args)
			}
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				c.call(src, call, n.Redirs)
			}
		}
	})
}

func (c *caller) call(src string, call *syntax.CallExpr, redirs []*syntax.Redirect) {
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
	if !readsScript(words) {
		return
	}
	for _, r := range redirs {
		if r.Hdoc != nil {
			end, _ := literal(r.Word)
			c.nested(strings.TrimSuffix(source(src, r.Hdoc), end), command.Env)
		}
	}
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
	nest(&c.walker, &c.Shell, func() {
		c.Env = env
		c.read(src)
	})
}

func readsScript(words []string) bool {
	i := program(words)
	if !isShell(words[i]) {
		return false
	}
	args := words[i+1:]
	operand, inline, _ := shellArgs(args)
	return !inline && (operand == "" || slices.Contains(args, "-s"))
}
