package capability

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxNesting = 8

type Script struct {
	Commands []string
	Paths    []string
	Images   []string
}

func Read(text string) Script {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var byHand reader
	byHand.readLines(text)
	parsed := reader{parser: syntax.NewParser()}
	parsed.read(text)
	return Script{
		Commands: union(byHand.out.Commands, parsed.out.Commands),
		Paths:    union(byHand.out.Paths, parsed.out.Paths),
		Images:   union(byHand.out.Images, parsed.out.Images),
	}
}

func union(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range lists {
		for _, s := range list {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

type reader struct {
	scope

	parser *syntax.Parser
	depth  int
	cds    int
	out    Script
}

type scope struct {
	dir     string
	stopped bool
}

func (r *reader) read(src string) {
	f, err := r.parser.Parse(strings.NewReader(src), "")
	if err != nil || r.depth > maxNesting {
		return
	}
	var saved []*scope
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if s := saved[len(saved)-1]; s != nil {
				r.scope = *s
			}
			saved = saved[:len(saved)-1]
			return true
		}
		var s *scope
		if childShell(n) {
			s = &scope{dir: r.dir, stopped: r.stopped}
		}
		saved = append(saved, s)
		switch n := n.(type) {
		case *syntax.Stmt:
			r.stmt(src, n)
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				r.call(src, n.Args)
			}
		}
		return true
	})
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

func (r *reader) stmt(src string, s *syntax.Stmt) {
	if readsStdin(src, s) {
		r.heredocs(src, s)
	}
	if b, ok := s.Cmd.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) && readsStdin(src, b.Y) {
		r.heredocs(src, b.X)
	}
}

func readsStdin(src string, s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return false
	}
	w := values(src, c.Args)
	for len(w) > 1 && (w[0] == "sudo" || w[0] == "env" || isAssignment(w[0])) {
		w = w[1:]
	}
	if !shell(w[0]) {
		return false
	}
	_, inline, ok := shellArgs(w[1:])
	return !ok && !inline
}

func (r *reader) heredocs(src string, s *syntax.Stmt) {
	for _, rd := range s.Redirs {
		if rd.Hdoc != nil {
			body := source(src, rd.Hdoc)
			r.nested(body[:max(strings.LastIndexByte(body, '\n'), 0)])
		}
	}
}

func (r *reader) nested(src string) {
	outer := r.scope
	r.depth++
	r.read(src)
	r.depth--
	r.scope = outer
}

func (r *reader) call(src string, args []*syntax.Word) {
	raw := make([]string, len(args))
	for i, a := range args {
		raw[i] = source(src, a)
	}
	r.out.Commands = append(r.out.Commands, strings.Join(raw, " "))
	w := values(src, args)
	if img, ok := containerRunImage(w); ok {
		r.out.Images = append(r.out.Images, img)
	}
	if shell(w[0]) {
		if script, inline, ok := shellArgs(w[1:]); ok && inline {
			r.nested(script)
		}
	}
	r.path(w)
}

func (r *reader) path(w []string) {
	if r.stopped {
		return
	}
	if w[0] == "cd" {
		r.cds++
		if len(w) != 2 || !safeRelative(w[1]) || r.cds > maxCdSegments || len(r.dir)+1+len(w[1]) > maxCdDirBytes {
			r.stopped = true
			return
		}
		r.dir = path.Join(r.dir, w[1])
		return
	}
	if rel, ok := wrapperPath(w); ok {
		r.out.Paths = append(r.out.Paths, path.Join(r.dir, rel))
	}
}

func (r *reader) readLines(src string) {
	for _, line := range lines(src) {
		r.out.Commands = append(r.out.Commands, line)
		if img, ok := containerRunImage(strings.Fields(line)); ok {
			r.out.Images = append(r.out.Images, img)
		}
	}
	for _, seg := range splitSegments(src) {
		if fields := strings.Fields(seg); len(fields) > 0 {
			r.path(fields)
		}
	}
}

func values(src string, args []*syntax.Word) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if v, ok := literal(a); ok {
			out[i] = v
		} else {
			out[i] = source(src, a)
		}
	}
	return out
}

func source(src string, w *syntax.Word) string {
	return src[w.Pos().Offset():w.End().Offset()]
}

func literal(w *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, q := range p.Parts {
				lit, ok := q.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}
