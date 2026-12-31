package dataflow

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
	SafeAs  Transforms
}

func (t *Tracer) Expressions(job model.Job, s model.Step) (expressions []Expression, limit string) {
	w := t.walk()
	script, isJavaScript := s.Script()
	if w.exhausted(len(script.Value)) {
		return nil, w.limit
	}
	in := t.job(job).inner("run", s.Env)
	readsAsData, safe := quotedHeredocs, InJSON
	if isJavaScript {
		readsAsData, safe = outsideStrings, JSONLiteral
	}
	data := readsAsData(script.Value)
	for i, e := range expression.Locate(script.Value) {
		if w.exhausted(returnedWork) {
			break
		}
		var safeAs Transforms
		if data[i] {
			safeAs = safe
		}
		expressions = append(expressions, Expression{
			Text: expression.OneLine(e.Text), Sources: append([]Source{}, w.returned(w.text(e.Text, in), job, s)...),
			Line: script.LineAt(e.Line), SafeAs: safeAs,
		})
	}
	return expressions, w.limit
}

func quotedHeredocs(text string) []bool {
	quotes := make([]bool, len(expression.All(text)))
	if !strings.Contains(text, "<<") || len(quotes) == 0 || len(text) > maxScriptLen {
		return quotes
	}
	r := newReader()
	stmts, _ := parse(r.conceal(text))
	var found []string
	for _, s := range stmts {
		for n := range syntax.Preorder(s) {
			s, ok := n.(*syntax.Stmt)
			if !ok || r.runs(s) {
				continue
			}
			for _, redir := range s.Redirs {
				if redir.Hdoc != nil && quoted(redir.Word) {
					found = append(found, placeholder.FindAllString(redir.Hdoc.Lit(), -1)...)
				}
			}
		}
	}
	for i := range quotes {
		quotes[i] = slices.Contains(found, concealed(i))
	}
	return quotes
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
