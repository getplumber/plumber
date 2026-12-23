package trace

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
)

const (
	outputFile   = "GITHUB_OUTPUT"
	teeCommand   = "tee"
	maxScriptLen = 64 * 1024
	maxWritten   = 10_000
)

var (
	placeholder = regexp.MustCompile(`__plumber_expr_(\d+)__`)
	verb        = regexp.MustCompile(`%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z%]`)
	escaped     = regexp.MustCompile("\\\\([$\"`\\\\])")
)

var (
	toFile = []syntax.RedirOperator{
		syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob, syntax.DplOut,
		syntax.RdrAll, syntax.AppAll, syntax.RdrAllClob, syntax.AppAllClob,
	}
	replacesValue = []syntax.ParExpOperator{syntax.AlternateUnset, syntax.AlternateUnsetOrNull}
	defaultsValue = []syntax.ParExpOperator{syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull}
)

type piece struct {
	literal, variable, expression string
}

type assignment struct {
	value       []piece
	conditional bool
}

type output struct {
	name  string
	value []piece
}

type script struct {
	assignments map[string][]assignment
	outputs     []output
	limit       string
}

func parseScript(text string) script {
	r := reader{script: script{assignments: map[string][]assignment{}}}
	if !strings.Contains(text, outputFile) {
		return r.script
	}
	if len(text) > maxScriptLen {
		r.script.limit = fmt.Sprintf("is longer than %d KB", maxScriptLen/1024)
		return r.script
	}
	text = expression.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), func(e string) string {
		r.expressions = append(r.expressions, e)
		return fmt.Sprintf("__plumber_expr_%d__", len(r.expressions)-1)
	})
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return r.script
	}
	r.stmts(file.Stmts, place{})
	r.script.outputs = outputs(r.written)
	return r.script
}

type place struct {
	toOutput, conditional bool
}

func (p place) maybe() place {
	p.conditional = true
	return p
}

type reader struct {
	script      script
	expressions []string
	written     []piece
}

func (r *reader) stmts(list []*syntax.Stmt, at place) {
	for _, s := range list {
		r.stmt(s, at)
	}
}

func (r *reader) stmt(s *syntax.Stmt, at place) {
	input, at := r.redirects(s.Redirs, at)
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		r.call(c, input, at)
	case *syntax.DeclClause:
		r.assign(c.Args, at)
	case *syntax.Block:
		r.stmts(c.Stmts, at)
	case *syntax.Subshell:
		r.stmts(c.Stmts, at.maybe())
	case *syntax.TimeClause:
		if c.Stmt != nil {
			r.stmt(c.Stmt, at)
		}
	case *syntax.IfClause:
		r.branches(c, at)
	case *syntax.WhileClause:
		r.stmts(slices.Concat(c.Cond, c.Do), at.maybe())
	case *syntax.ForClause:
		r.loop(c, at.maybe())
	case *syntax.CaseClause:
		for _, item := range c.Items {
			r.stmts(item.Stmts, at.maybe())
		}
	case *syntax.FuncDecl:
		r.stmt(c.Body, place{conditional: true})
	case *syntax.BinaryCmd:
		r.binary(c, at)
	}
}

func (r *reader) redirects(list []*syntax.Redirect, at place) ([]piece, place) {
	var input []piece
	for _, redir := range list {
		switch {
		case slices.Contains(toFile, redir.Op) && (redir.N == nil || redir.N.Value == "1"):
			at.toOutput = r.isOutputFile(redir.Word)
		case redir.Hdoc != nil:
			input = r.word(redir.Hdoc)
		case redir.Op == syntax.WordHdoc:
			input = append(r.word(redir.Word), piece{literal: "\n"})
		}
	}
	return input, at
}

func (r *reader) branches(c *syntax.IfClause, at place) {
	r.stmts(c.Cond, at)
	r.stmts(c.Then, at.maybe())
	if c.Else != nil {
		r.branches(c.Else, at.maybe())
	}
}

func (r *reader) loop(c *syntax.ForClause, at place) {
	if words, ok := c.Loop.(*syntax.WordIter); ok && words.Name != nil {
		for _, item := range words.Items {
			r.set(words.Name.Value, r.word(item), true)
		}
	}
	r.stmts(c.Do, at)
}

func (r *reader) binary(c *syntax.BinaryCmd, at place) {
	if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
		r.stmt(c.X, place{toOutput: r.teesToOutput(c.Y), conditional: true})
	} else {
		r.stmt(c.X, at)
	}
	r.stmt(c.Y, at.maybe())
}

func (r *reader) call(c *syntax.CallExpr, input []piece, at place) {
	if len(c.Args) == 0 {
		r.assign(c.Assigns, at)
		return
	}
	args := make([][]piece, len(c.Args))
	for i, a := range c.Args {
		args[i] = r.word(a)
	}
	command := literal(args[0])
	args = args[1:]
	switch command {
	case "read", "mapfile", "readarray":
		for _, a := range args {
			r.set(literal(a), nil, at.conditional)
		}
	case teeCommand:
		at.toOutput = at.toOutput || slices.ContainsFunc(args, namesOutputFile)
	}
	if at.toOutput {
		r.write(prints(command, args, input))
	}
}

func (r *reader) write(pieces []piece, complete bool) {
	if !complete || len(r.written)+len(pieces) > maxWritten {
		r.script.limit = "writes too much to $" + outputFile
	}
	r.written = append(r.written, pieces[:min(len(pieces), maxWritten-len(r.written))]...)
}

func prints(command string, args [][]piece, input []piece) (pieces []piece, complete bool) {
	switch command {
	case "echo":
		return echo(args), true
	case "printf":
		return printf(args)
	case "cat", teeCommand:
		return input, true
	}
	return []piece{{literal: "\n"}}, true
}

func (r *reader) assign(list []*syntax.Assign, at place) {
	for _, a := range list {
		if a.Name != nil && !a.Naked {
			r.set(a.Name.Value, r.word(a.Value), at.conditional || a.Append)
		}
	}
}

func (r *reader) set(name string, value []piece, conditional bool) {
	r.script.assignments[name] = append(r.script.assignments[name], assignment{value: value, conditional: conditional})
}

func (r *reader) isOutputFile(w *syntax.Word) bool {
	return namesOutputFile(r.word(w))
}

func namesOutputFile(pieces []piece) bool {
	return slices.Contains(pieces, piece{variable: outputFile})
}

func (r *reader) teesToOutput(s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	return ok && len(c.Args) > 0 && c.Args[0].Lit() == teeCommand && slices.ContainsFunc(c.Args[1:], r.isOutputFile)
}

func (r *reader) word(w *syntax.Word) []piece {
	if w == nil {
		return nil
	}
	return r.parts(w.Parts)
}

func (r *reader) parts(parts []syntax.WordPart) []piece {
	var out []piece
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			out = append(out, r.restore(escaped.ReplaceAllString(p.Value, "$1"))...)
		case *syntax.SglQuoted:
			value := p.Value
			if p.Dollar {
				value = unescape(value)
			}
			out = append(out, r.restore(value)...)
		case *syntax.DblQuoted:
			out = append(out, r.parts(p.Parts)...)
		case *syntax.ParamExp:
			out = append(out, r.parameter(p)...)
		default:
			out = append(out, piece{})
		}
	}
	return out
}

func (r *reader) parameter(p *syntax.ParamExp) []piece {
	if p.Length || p.Excl || p.Param == nil {
		return []piece{{}}
	}
	variable := piece{variable: p.Param.Value}
	if p.Exp == nil {
		return []piece{variable}
	}
	switch {
	case slices.Contains(replacesValue, p.Exp.Op):
		return r.word(p.Exp.Word)
	case slices.Contains(defaultsValue, p.Exp.Op):
		return append([]piece{variable}, r.word(p.Exp.Word)...)
	}
	return []piece{variable}
}

func (r *reader) restore(text string) []piece {
	var out []piece
	from := 0
	for _, m := range placeholder.FindAllStringSubmatchIndex(text, -1) {
		i, err := strconv.Atoi(text[m[2]:m[3]])
		if err != nil || i >= len(r.expressions) {
			continue
		}
		out = append(appendLiteral(out, text[from:m[0]]), piece{expression: r.expressions[i]})
		from = m[1]
	}
	return appendLiteral(out, text[from:])
}

func literal(pieces []piece) string {
	if len(pieces) == 1 {
		return pieces[0].literal
	}
	return ""
}

func appendLiteral(out []piece, text string) []piece {
	if text == "" {
		return out
	}
	return append(out, piece{literal: text})
}

func unescape(text string) string {
	return strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r").Replace(text)
}

func echo(args [][]piece) []piece {
	newline, escapes := true, false
	for len(args) > 0 {
		option := literal(args[0])
		if len(option) < 2 || option[0] != '-' || strings.Trim(option[1:], "neE") != "" {
			break
		}
		newline = newline && !strings.Contains(option, "n")
		escapes = escapes || strings.Contains(option, "e")
		args = args[1:]
	}
	var out []piece
	for i, a := range args {
		if i > 0 {
			out = append(out, piece{literal: " "})
		}
		for _, p := range a {
			if escapes {
				p.literal = unescape(p.literal)
			}
			out = append(out, p)
		}
	}
	if newline {
		out = append(out, piece{literal: "\n"})
	}
	return out
}

func printf(args [][]piece) (out []piece, complete bool) {
	if len(args) > 0 && literal(args[0]) == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return nil, true
	}
	format, values := args[0], args[1:]
	for size := 0; ; {
		left := len(values)
		for _, p := range format {
			if p.literal == "" {
				out = append(out, p)
				continue
			}
			from := 0
			for _, m := range verb.FindAllStringIndex(p.literal, -1) {
				out = appendLiteral(out, unescape(p.literal[from:m[0]]))
				from = m[1]
				if p.literal[m[1]-1] == '%' {
					out = appendLiteral(out, "%")
				} else if len(values) > 0 {
					out = append(out, values[0]...)
					values = values[1:]
				}
			}
			out = appendLiteral(out, unescape(p.literal[from:]))
			size += len(p.literal)
		}
		if len(values) == 0 || len(values) == left {
			return out, true
		}
		if len(out) > maxWritten || size > maxScriptLen {
			return out, false
		}
	}
}

func outputs(written []piece) []output {
	all := lines(written)
	var out []output
	for i := 0; i < len(all); i++ {
		line := all[i]
		if len(line) == 0 {
			continue
		}
		first := line[0].literal
		at := strings.IndexByte(first, '=')
		if block := strings.Index(first, "<<"); block >= 0 && (at < 0 || block < at) {
			o := output{name: strings.TrimSpace(first[:block])}
			delimiter := cut(line, block+2)
			for i++; i < len(all) && !slices.Equal(all[i], delimiter); i++ {
				o.value = append(o.value, all[i]...)
			}
			out = append(out, o)
			continue
		}
		if at >= 0 {
			out = append(out, output{name: strings.TrimSpace(first[:at]), value: cut(line, at+1)})
		}
	}
	return out
}

func cut(line []piece, n int) []piece {
	return append(appendLiteral(nil, line[0].literal[n:]), line[1:]...)
}

func lines(pieces []piece) [][]piece {
	var out [][]piece
	var line []piece
	var text strings.Builder
	flush := func() {
		line = appendLiteral(line, text.String())
		text.Reset()
	}
	for _, p := range pieces {
		if p.literal == "" {
			flush()
			line = append(line, p)
			continue
		}
		for i, part := range strings.Split(p.literal, "\n") {
			if i > 0 {
				flush()
				out = append(out, line)
				line = nil
			}
			text.WriteString(part)
		}
	}
	flush()
	return append(out, line)
}
