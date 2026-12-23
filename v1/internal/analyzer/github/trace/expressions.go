package trace

import (
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type Expression struct {
	Text    string
	Sources []Source
	Line    int
	Literal bool
}

func (t *Tracer) Expressions(job model.Job, s model.Step) (expressions []Expression, limit string) {
	w := t.walk()
	if w.exhausted(len(s.Run)) {
		return nil, w.limit
	}
	in := t.job(job).inner("run", s.Env)
	literal := quotedHeredocs(s.Run)
	for i, e := range expression.Locate(s.Run) {
		if w.exhausted(returnedWork) {
			break
		}
		expressions = append(expressions, Expression{
			Text: oneLine(e.Text), Sources: append([]Source{}, w.returned(w.text(e.Text, in))...),
			Line: s.ScriptLine(e.Line), Literal: slices.Contains(literal, concealed(i)),
		})
	}
	return expressions, w.limit
}

func oneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

func quotedHeredocs(text string) []string {
	if !strings.Contains(text, "<<") || !strings.Contains(text, "${{") || len(text) > maxScriptLen {
		return nil
	}
	r := newReader()
	stmts, _ := parse(r.conceal(text))
	var out []string
	for _, s := range stmts {
		for n := range syntax.Preorder(s) {
			s, ok := n.(*syntax.Stmt)
			if !ok || r.runs(s) {
				continue
			}
			for _, redir := range s.Redirs {
				if redir.Hdoc != nil && quoted(redir.Word) {
					out = append(out, placeholder.FindAllString(redir.Hdoc.Lit(), -1)...)
				}
			}
		}
	}
	return out
}

func (r *reader) runs(s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return false
	}
	command, _ := program(r.words(c.Args))
	return command == "ssh" || slices.Contains(shells, command)
}

func quoted(w *syntax.Word) bool {
	return slices.ContainsFunc(w.Parts, func(p syntax.WordPart) bool {
		switch p.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		}
		return false
	})
}
