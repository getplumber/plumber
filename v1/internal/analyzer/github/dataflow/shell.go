package dataflow

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
)

const (
	outputFile = "GITHUB_OUTPUT"
	envFile    = "GITHUB_ENV"
	pathFile   = "GITHUB_PATH"
	teeCommand = "tee"

	concealedPrefix = "__plumber_expr_"

	maxScriptLen = 64 * 1024
	maxWritten   = 10_000

	maxScriptWork = 200_000
	fragmentWork  = 200
)

var (
	placeholder  = regexp.MustCompile(`__plumber_expr_(\d+)__`)
	verb         = regexp.MustCompile(`%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z%]`)
	shellCommand = regexp.MustCompile(`^-[a-z]*c$`)
	escaped      = regexp.MustCompile("\\\\([$\"`\\\\])")
	heredoc      = regexp.MustCompile(`<<-?\s*["']?(\w+)`)

	writesRunnerFile = regexp.MustCompile(`(?i)GITHUB[_.](OUTPUT|ENV|PATH)\b`)
)

var (
	runnerFiles = []string{outputFile, envFile, pathFile}
	shells      = []string{"bash", "sh", "dash", "ksh", "zsh"}
	silent      = []string{"[", "test", ":", "true", "false", "cd", "exit", "read", "mapfile", "readarray", "set", "unset"}
	printers    = []string{"echo", "printf"}
	sudoValues  = []string{"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"}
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

	transforms Transforms
}

type assignment struct {
	value       []piece
	conditional bool
	position    int
}

type output struct {
	name  string
	value []piece
}

type write struct {
	file     string
	line     int
	position int
	values   []piece
}

type script struct {
	assignments map[string][]assignment
	outputs     []output
	writes      []write
	limit       string
	work        int
}

type reader struct {
	script      script
	expressions []string
	written     []piece
	added       []int
	above       int
	within      int
	position    int
	recorded    map[string]*record
	delimiters  map[string][]piece
}

func parseScript(text string) script {
	r := newReader()
	if !writesRunnerFile.MatchString(text) {
		return r.script
	}
	if len(text) > maxScriptLen {
		r.script.limit = fmt.Sprintf("is longer than %d KB", maxScriptLen/1024)
		return r.script
	}
	r.script.work = len(text)
	text = r.conceal(text)
	if stmts, ok := parse(text); ok {
		r.stmts(stmts, place{})
	} else {
		r.fragments(strings.Split(text, "\n"))
	}
	r.script.outputs = outputs(r.written)
	if r.script.work > maxScriptWork {
		r.script.limit = "is too complex to follow"
	}
	return r.script
}

func newReader() *reader {
	return &reader{
		script: script{assignments: map[string][]assignment{}}, recorded: map[string]*record{}, delimiters: map[string][]piece{},
	}
}

func (r *reader) fragments(lines []string) {
	for i := 0; i < len(lines); i++ {
		r.script.work += fragmentWork
		fragment := lines[i]
		last := i
		if m := heredoc.FindStringSubmatch(fragment); m != nil {
			end := slices.IndexFunc(lines[i:], func(l string) bool { return strings.TrimSpace(l) == m[1] })
			if end > 0 {
				last = i + end
				fragment = strings.Join(lines[i:last+1], "\n")
			}
		}
		if stmts, ok := parse(fragment); ok {
			r.above = i
			r.stmts(stmts, place{conditional: true})
			i = last
		}
	}
}

func parse(text string) (stmts []*syntax.Stmt, ok bool) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
	if err != nil {
		return nil, false
	}
	return file.Stmts, true
}

func concealed(i int) string {
	return concealedPrefix + strconv.Itoa(i) + "__"
}

func (r *reader) conceal(text string) string {
	text = expression.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), func(e string) string {
		r.expressions = append(r.expressions, e)
		return concealed(len(r.expressions) - 1)
	})
	added := 0
	for line := range strings.SplitSeq(text, "\n") {
		r.added = append(r.added, added)
		for _, p := range r.restore(line) {
			added += strings.Count(p.expression, "\n")
		}
	}
	return text
}

type place struct {
	file        string
	input       func() []piece
	fromCommand bool
	conditional bool
}

func (p place) maybe() place {
	p.conditional = true
	return p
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
		r.call(s, c, input, at)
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
			at.file = runnerFile(r.word(redir.Word))
		case redir.Hdoc != nil:
			input = r.word(redir.Hdoc)
			at.input, at.fromCommand = func() []piece { return input }, false
		case redir.Op == syntax.WordHdoc:
			input = append(r.word(redir.Word), piece{literal: "\n"})
			at.input, at.fromCommand = func() []piece { return input }, false
		case redir.Op == syntax.RdrIn:
			at.input, at.fromCommand = sync.OnceValue(func() []piece { return r.mentions(redir.Word) }), true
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
		x := place{input: at.input, fromCommand: at.fromCommand, conditional: true}
		if r.teesToOutput(c.Y) {
			x.file = outputFile
		}
		r.stmt(c.X, x)
		at.input, at.fromCommand = sync.OnceValue(func() []piece { return r.mentions(c.X) }), true
	} else {
		r.stmt(c.X, at)
	}
	r.stmt(c.Y, at.maybe())
}

func (r *reader) call(s *syntax.Stmt, c *syntax.CallExpr, input []piece, at place) {
	if len(c.Args) == 0 {
		r.assign(c.Assigns, at)
		return
	}
	command, args := program(r.words(c.Args))
	words := c.Args[len(c.Args)-len(args):]
	switch {
	case command == "read", command == "mapfile", command == "readarray":
		var value []piece
		if at.input != nil {
			value = at.input()
		}
		if at.fromCommand {
			value = extracted(value)
		}
		for _, a := range args {
			r.set(literal(a), value, at.conditional)
		}
	case command == "eval":
		r.nested(s, words, at)
	case slices.Contains(shells, command):
		i := slices.IndexFunc(args, func(a []piece) bool { return shellCommand.MatchString(literal(a)) })
		if i >= 0 && i+1 < len(words) {
			r.nested(s, words[i+1:i+2], at)
		}
	}
	files := map[string]bool{at.file: true}
	if command == teeCommand {
		for _, a := range args {
			files[runnerFile(a)] = true
		}
	}
	if files[outputFile] {
		r.write(prints(command, args, input))
	}
	for _, file := range []string{envFile, pathFile} {
		if files[file] {
			r.record(file, s, command, args, at)
		}
	}
}

func (r *reader) nested(s *syntax.Stmt, words []*syntax.Word, at place) {
	texts := make([]string, len(words))
	for i, w := range words {
		texts[i] = source(w.Parts)
	}
	stmts, ok := parse(strings.Join(texts, " "))
	if !ok {
		return
	}
	outer := r.within
	if outer == 0 {
		r.within = r.line(s)
	}
	r.stmts(stmts, at.maybe())
	r.within = outer
}

func source(parts []syntax.WordPart) string {
	var out strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			out.WriteString(escaped.ReplaceAllString(p.Value, "$1"))
		case *syntax.SglQuoted:
			out.WriteString(p.Value)
		case *syntax.DblQuoted:
			out.WriteString(source(p.Parts))
		default:
			_ = syntax.NewPrinter().Print(&out, p) //nolint:errcheck // a strings.Builder never fails
		}
	}
	return out.String()
}

func (r *reader) line(node syntax.Node) int {
	if r.within > 0 {
		return r.within
	}
	i := r.above + int(node.Pos().Line()) - 1
	return i + 1 + r.added[i]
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
	r.position++
	r.script.work += len(value)
	if r.script.work > maxScriptWork {
		value = nil
	}
	r.script.assignments[name] = append(r.script.assignments[name], assignment{value: value, conditional: conditional, position: r.position})
}

func program(args [][]piece) (command string, rest [][]piece) {
	if literal(args[0]) == "sudo" {
		args = args[1:]
		for len(args) > 0 && strings.HasPrefix(literal(args[0]), "-") {
			skipped := 1
			if slices.Contains(sudoValues, literal(args[0])) {
				skipped = 2
			}
			args = args[min(len(args), skipped):]
		}
	}
	if len(args) == 0 {
		return "", nil
	}
	return literal(args[0]), args[1:]
}

func runnerFile(pieces []piece) string {
	for _, p := range pieces {
		name := p.variable
		if context, ok := strings.CutPrefix(strings.ToLower(expression.Unwrap(p.expression)), "github."); ok {
			name = "GITHUB_" + strings.ToUpper(context)
		}
		if slices.Contains(runnerFiles, name) {
			return name
		}
	}
	return ""
}

func (r *reader) teesToOutput(s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return false
	}
	command, args := program(r.words(c.Args))
	return command == teeCommand && slices.ContainsFunc(args, func(a []piece) bool { return runnerFile(a) == outputFile })
}

func (r *reader) words(list []*syntax.Word) [][]piece {
	out := make([][]piece, len(list))
	for i, w := range list {
		out[i] = r.word(w)
	}
	return out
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
	variable := piece{variable: p.Param.Value, transforms: r.replacement(p.Repl)}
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

func (r *reader) replacement(p *syntax.Replace) Transforms {
	if p == nil {
		return 0
	}
	pattern := literal(r.word(p.Orig))
	if p.All && (strings.Contains(pattern, "\n") || strings.HasPrefix(pattern, "[^")) {
		return Replaced | OneLine
	}
	return Replaced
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
