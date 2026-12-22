package github

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// maxScriptLen bounds the scripts parsed for their outputs: the parser
// recurses on nested commands, and a stack overflow cannot be recovered.
const maxScriptLen = 64 * 1024

// shellPiece is one piece of a text a script builds: a literal, a shell
// variable, a `${{ }}` expression, or a value only the run knows (a
// command substitution), when all three are empty.
type shellPiece struct {
	literal, variable, expression string
}

// shellAssignment is one value a script gives a variable. conditional is
// true when the script may not run it: in an if, a loop, a case, a
// function, a subshell, or after && or ||.
type shellAssignment struct {
	value       []shellPiece
	conditional bool
}

// shellOutput is one `name=value` a script writes to $GITHUB_OUTPUT. name
// is empty for a line only the run knows, which can set any output.
type shellOutput struct {
	name  string
	value []shellPiece
}

// shellScript is what a run script does to its variables and outputs.
type shellScript struct {
	assignments map[string][]shellAssignment
	outputs     []shellOutput
}

var (
	expressionText        = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
	expressionPlaceholder = regexp.MustCompile(`__plumber_expr_(\d+)__`)
	printfVerb            = regexp.MustCompile(`%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z%]`)
	shellEscape           = regexp.MustCompile("\\\\([$\"`\\\\])")
)

// parseShellScript reads a bash script. A script bash would refuse, one of
// another shell included, gives no assignment and no output.
func parseShellScript(script string) shellScript {
	r := scriptReader{script: shellScript{assignments: map[string][]shellAssignment{}}}
	if len(script) > maxScriptLen || !strings.Contains(script, "GITHUB_OUTPUT") {
		return r.script
	}
	// GitHub writes the expressions in before the shell runs, wherever they
	// stand: a plain word in their place parses in every position.
	text := expressionText.ReplaceAllStringFunc(strings.ReplaceAll(script, "\r\n", "\n"), func(e string) string {
		r.expressions = append(r.expressions, e)
		return fmt.Sprintf("__plumber_expr_%d__", len(r.expressions)-1)
	})
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return r.script
	}
	r.stmts(file.Stmts, shellContext{})
	r.script.outputs = outputsOf(r.written)
	return r.script
}

// shellContext is where a statement stands: whether its standard output
// goes to $GITHUB_OUTPUT, and whether the script may skip it.
type shellContext struct {
	toOutput, conditional bool
}

type scriptReader struct {
	script      shellScript
	expressions []string
	// written is the text the script writes to $GITHUB_OUTPUT.
	written []shellPiece
}

func (r *scriptReader) stmts(list []*syntax.Stmt, ctx shellContext) {
	for _, s := range list {
		r.stmt(s, ctx)
	}
}

func (r *scriptReader) stmt(s *syntax.Stmt, ctx shellContext) {
	var input []shellPiece
	for _, redir := range s.Redirs {
		switch redir.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll, syntax.DplOut:
			if redir.N == nil || redir.N.Value == "1" {
				ctx.toOutput = r.namesOutputFile(redir.Word)
			}
		case syntax.Hdoc, syntax.DashHdoc:
			input = r.word(redir.Hdoc)
		case syntax.WordHdoc:
			input = append(r.word(redir.Word), shellPiece{literal: "\n"})
		}
	}
	maybe := shellContext{toOutput: ctx.toOutput, conditional: true}
	switch c := s.Cmd.(type) {
	case *syntax.CallExpr:
		r.call(c, input, ctx)
	case *syntax.DeclClause:
		r.assign(c.Args, ctx)
	case *syntax.Block:
		r.stmts(c.Stmts, ctx)
	case *syntax.Subshell:
		r.stmts(c.Stmts, maybe)
	case *syntax.TimeClause:
		if c.Stmt != nil {
			r.stmt(c.Stmt, ctx)
		}
	case *syntax.IfClause:
		r.stmts(c.Cond, ctx)
		for branch := c; branch != nil; branch = branch.Else {
			if branch != c {
				r.stmts(branch.Cond, maybe)
			}
			r.stmts(branch.Then, maybe)
		}
	case *syntax.WhileClause:
		r.stmts(c.Cond, maybe)
		r.stmts(c.Do, maybe)
	case *syntax.ForClause:
		if loop, ok := c.Loop.(*syntax.WordIter); ok && loop.Name != nil {
			for _, item := range loop.Items {
				r.set(loop.Name.Value, r.word(item), true)
			}
		}
		r.stmts(c.Do, maybe)
	case *syntax.CaseClause:
		for _, item := range c.Items {
			r.stmts(item.Stmts, maybe)
		}
	case *syntax.FuncDecl:
		r.stmt(c.Body, shellContext{conditional: true})
	case *syntax.BinaryCmd:
		if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
			r.stmt(c.X, shellContext{toOutput: r.teesToOutput(c.Y), conditional: true})
			r.stmt(c.Y, maybe)
			return
		}
		r.stmt(c.X, ctx)
		r.stmt(c.Y, maybe)
	}
}

// call reads one simple command: its assignments when it runs nothing, the
// text it prints when it is one that prints what it is given.
func (r *scriptReader) call(c *syntax.CallExpr, input []shellPiece, ctx shellContext) {
	if len(c.Args) == 0 {
		r.assign(c.Assigns, ctx)
		return
	}
	args := make([][]shellPiece, len(c.Args))
	for i, a := range c.Args {
		args[i] = r.word(a)
	}
	name := literalText(args[0])
	args = args[1:]
	if name == "read" || name == "mapfile" || name == "readarray" {
		for _, a := range args {
			r.set(literalText(a), []shellPiece{{}}, ctx.conditional)
		}
	}
	if name == "tee" {
		ctx.toOutput = ctx.toOutput || slices.ContainsFunc(args, isOutputFile)
	}
	if !ctx.toOutput {
		return
	}
	switch name {
	case "echo":
		r.written = append(r.written, echoed(args)...)
	case "printf":
		if len(args) > 0 && literalText(args[0]) == "--" {
			args = args[1:]
		}
		r.written = append(r.written, printed(args)...)
	case "cat":
		if len(input) == 0 || slices.ContainsFunc(args, isFileArgument) {
			r.written = append(r.written, unknownLine...)
		}
		r.written = append(r.written, input...)
	case "tee":
		r.written = append(r.written, input...)
	default:
		r.written = append(r.written, unknownLine...)
	}
}

// unknownLine is what a command whose output only the run knows prints.
var unknownLine = []shellPiece{{}, {literal: "\n"}}

// isFileArgument reports whether an argument of cat is a file: neither an
// option nor `-`, its standard input.
func isFileArgument(arg []shellPiece) bool {
	return !strings.HasPrefix(literalText(arg), "-")
}

func (r *scriptReader) assign(list []*syntax.Assign, ctx shellContext) {
	for _, a := range list {
		switch {
		case a.Name == nil || a.Naked:
		case a.Value != nil:
			r.set(a.Name.Value, r.word(a.Value), ctx.conditional || a.Append)
		case a.Array != nil:
			r.set(a.Name.Value, []shellPiece{{}}, ctx.conditional)
		default:
			r.set(a.Name.Value, nil, ctx.conditional)
		}
	}
}

func (r *scriptReader) set(name string, value []shellPiece, conditional bool) {
	r.script.assignments[name] = append(r.script.assignments[name], shellAssignment{value, conditional})
}

// namesOutputFile reports whether a redirection's target is $GITHUB_OUTPUT.
func (r *scriptReader) namesOutputFile(w *syntax.Word) bool {
	return w != nil && isOutputFile(r.word(w))
}

func isOutputFile(pieces []shellPiece) bool {
	return slices.ContainsFunc(pieces, func(p shellPiece) bool { return p.variable == "GITHUB_OUTPUT" })
}

func (r *scriptReader) teesToOutput(s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 || c.Args[0].Lit() != "tee" {
		return false
	}
	return slices.ContainsFunc(c.Args[1:], r.namesOutputFile)
}

func (r *scriptReader) word(w *syntax.Word) []shellPiece {
	if w == nil {
		return nil
	}
	return r.parts(w.Parts)
}

func (r *scriptReader) parts(parts []syntax.WordPart) []shellPiece {
	var out []shellPiece
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			out = append(out, r.literal(shellEscape.ReplaceAllString(p.Value, "$1"))...)
		case *syntax.SglQuoted:
			value := p.Value
			if p.Dollar {
				value = unescaped(value)
			}
			out = append(out, r.literal(value)...)
		case *syntax.DblQuoted:
			out = append(out, r.parts(p.Parts)...)
		case *syntax.ParamExp:
			out = append(out, r.parameter(p)...)
		default:
			out = append(out, shellPiece{})
		}
	}
	return out
}

// parameter is what `$NAME` and `${NAME...}` can expand to: the variable,
// and the word an operator such as `:-` gives in its place.
func (r *scriptReader) parameter(p *syntax.ParamExp) []shellPiece {
	if p.Length || p.Excl || p.Param == nil {
		return []shellPiece{{}}
	}
	variable := shellPiece{variable: p.Param.Value}
	if p.Exp == nil {
		return []shellPiece{variable}
	}
	switch p.Exp.Op {
	case syntax.AlternateUnset, syntax.AlternateUnsetOrNull:
		return r.word(p.Exp.Word)
	case syntax.DefaultUnset, syntax.DefaultUnsetOrNull, syntax.AssignUnset, syntax.AssignUnsetOrNull:
		return append([]shellPiece{variable}, r.word(p.Exp.Word)...)
	}
	return []shellPiece{variable}
}

// literal is text with the expressions parseShellScript took out put back.
func (r *scriptReader) literal(text string) []shellPiece {
	var out []shellPiece
	from := 0
	for _, m := range expressionPlaceholder.FindAllStringSubmatchIndex(text, -1) {
		i, err := strconv.Atoi(text[m[2]:m[3]])
		if err != nil || i >= len(r.expressions) {
			continue
		}
		if m[0] > from {
			out = append(out, shellPiece{literal: text[from:m[0]]})
		}
		out = append(out, shellPiece{expression: r.expressions[i]})
		from = m[1]
	}
	if from < len(text) {
		out = append(out, shellPiece{literal: text[from:]})
	}
	return out
}

// literalText is the text of pieces, "" when they hold anything else.
func literalText(pieces []shellPiece) string {
	if len(pieces) == 1 {
		return pieces[0].literal
	}
	return ""
}

func unescaped(text string) string {
	return strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t", `\r`, "\r").Replace(text)
}

// echoed is what echo prints.
func echoed(args [][]shellPiece) []shellPiece {
	newline, escapes := true, false
	for len(args) > 0 {
		option := literalText(args[0])
		if len(option) < 2 || option[0] != '-' || strings.Trim(option[1:], "neE") != "" {
			break
		}
		newline = newline && !strings.Contains(option, "n")
		escapes = escapes || strings.Contains(option, "e")
		args = args[1:]
	}
	var out []shellPiece
	for i, a := range args {
		if i > 0 {
			out = append(out, shellPiece{literal: " "})
		}
		for _, p := range a {
			if escapes && p.literal != "" {
				p.literal = unescaped(p.literal)
			}
			out = append(out, p)
		}
	}
	if newline {
		out = append(out, shellPiece{literal: "\n"})
	}
	return out
}

// printed is what printf prints: its format with each verb replaced by the
// next argument, the format used again while arguments are left.
func printed(args [][]shellPiece) []shellPiece {
	if len(args) == 0 {
		return nil
	}
	format, values := args[0], args[1:]
	var out []shellPiece
	for {
		left := len(values)
		for _, p := range format {
			if p.literal == "" {
				out = append(out, p)
				continue
			}
			from := 0
			for _, m := range printfVerb.FindAllStringIndex(p.literal, -1) {
				out = appendLiteral(out, unescaped(p.literal[from:m[0]]))
				from = m[1]
				if p.literal[m[1]-1] == '%' {
					out = appendLiteral(out, "%")
				} else if len(values) > 0 {
					out = append(out, values[0]...)
					values = values[1:]
				}
			}
			out = appendLiteral(out, unescaped(p.literal[from:]))
		}
		if len(values) == 0 || len(values) == left {
			return out
		}
	}
}

func appendLiteral(out []shellPiece, text string) []shellPiece {
	if text == "" {
		return out
	}
	return append(out, shellPiece{literal: text})
}

// outputsOf reads the outputs out of the text written to $GITHUB_OUTPUT:
// `name=value` lines, and `name<<DELIMITER` blocks.
func outputsOf(written []shellPiece) []shellOutput {
	lines := linesOf(written)
	var out []shellOutput
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if len(line) == 0 {
			continue
		}
		if line[0].literal == "" {
			out = append(out, shellOutput{value: []shellPiece{{}}})
			continue
		}
		at := strings.IndexByte(line[0].literal, '=')
		if block := strings.Index(line[0].literal, "<<"); block >= 0 && (at < 0 || block < at) {
			o := shellOutput{name: strings.TrimSpace(line[0].literal[:block])}
			delimiter := cutPiece(line, block+2)
			for i++; i < len(lines) && !slices.Equal(lines[i], delimiter); i++ {
				o.value = append(o.value, lines[i]...)
			}
			out = append(out, o)
			continue
		}
		if at >= 0 {
			out = append(out, shellOutput{name: strings.TrimSpace(line[0].literal[:at]), value: cutPiece(line, at+1)})
		}
	}
	return out
}

// cutPiece is line without the first n bytes of its first piece.
func cutPiece(line []shellPiece, n int) []shellPiece {
	return append(appendLiteral(nil, line[0].literal[n:]), line[1:]...)
}

// linesOf splits pieces at the newlines of their literals, neighbouring
// literals joined.
func linesOf(pieces []shellPiece) [][]shellPiece {
	lines := [][]shellPiece{nil}
	var literal strings.Builder
	flush := func() {
		if literal.Len() > 0 {
			last := len(lines) - 1
			lines[last] = append(lines[last], shellPiece{literal: literal.String()})
			literal.Reset()
		}
	}
	for _, p := range pieces {
		if p.literal == "" {
			flush()
			lines[len(lines)-1] = append(lines[len(lines)-1], p)
			continue
		}
		for i, text := range strings.Split(p.literal, "\n") {
			if i > 0 {
				flush()
				lines = append(lines, nil)
			}
			literal.WriteString(text)
		}
	}
	flush()
	return lines
}
