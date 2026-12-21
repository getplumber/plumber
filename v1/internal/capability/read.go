package capability

import (
	"path"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

type Script struct {
	Commands []string
	Paths    []string
	Images   []string
}

func Read(text string) Script {
	var r reader
	r.read(strings.ReplaceAll(text, "\r\n", "\n"))
	return r.out
}

type reader struct {
	scope

	cds int
	out Script
}

type scope struct {
	dir     string
	stopped bool
}

func (r *reader) read(src string) {
	f, err := syntax.NewParser().Parse(strings.NewReader(src), "")
	if err != nil {
		r.readLines(src)
		return
	}
	var stack []syntax.Node
	var saved []scope
	syntax.Walk(f, func(n syntax.Node) bool {
		if n == nil {
			if scoped(stack[len(stack)-1]) {
				r.scope, saved = saved[len(saved)-1], saved[:len(saved)-1]
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		if scoped(n) {
			saved = append(saved, r.scope)
		}
		switch n := n.(type) {
		case *syntax.Stmt:
			r.stmt(src, n)
		case *syntax.CallExpr:
			if len(n.Args) > 0 {
				r.call(words(src, n.Args))
			}
		}
		return true
	})
}

func scoped(n syntax.Node) bool {
	switch n.(type) {
	case *syntax.Subshell, *syntax.CmdSubst, *syntax.ProcSubst:
		return true
	}
	return false
}

func (r *reader) stmt(src string, s *syntax.Stmt) {
	if runsStdin(src, s) {
		r.heredocs(src, s)
		return
	}
	if b, ok := s.Cmd.(*syntax.BinaryCmd); ok && b.Op == syntax.Pipe && runsStdin(src, b.Y) {
		r.heredocs(src, b.X)
	}
}

func runsStdin(src string, s *syntax.Stmt) bool {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return false
	}
	w := words(src, c.Args)
	if !shell(w[0]) {
		return false
	}
	return !slices.ContainsFunc(w[1:], func(a string) bool {
		return !strings.HasPrefix(a, "-") || strings.ContainsRune(a[1:], 'c')
	})
}

func (r *reader) heredocs(src string, s *syntax.Stmt) {
	for _, rd := range s.Redirs {
		if rd.Hdoc != nil && (rd.Op == syntax.Hdoc || rd.Op == syntax.DashHdoc) {
			body := src[rd.Hdoc.Pos().Offset():rd.Hdoc.End().Offset()]
			r.read(body[:max(strings.LastIndexByte(body, '\n'), 0)])
		}
	}
}

func (r *reader) call(w []string) {
	r.out.Commands = append(r.out.Commands, strings.Join(w, " "))
	if img, ok := containerRunImage(w); ok {
		r.out.Images = append(r.out.Images, img)
	}
	if script, ok := inlineScript(w); ok {
		r.read(script)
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
	if rel, ok := segmentWrapperPath(w); ok {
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

func words(src string, args []*syntax.Word) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = src[a.Pos().Offset():a.End().Offset()]
	}
	return out
}

func shell(word string) bool {
	switch path.Base(strings.Trim(word, `"'`)) {
	case "sh", "bash":
		return true
	}
	return false
}

func inlineScript(w []string) (string, bool) {
	if !shell(w[0]) {
		return "", false
	}
	for i := 1; i+1 < len(w); i++ {
		if strings.HasPrefix(w[i], "-") && strings.ContainsRune(w[i][1:], 'c') {
			return unquote(w[i+1]), true
		}
	}
	return "", false
}

func unquote(word string) string {
	if len(word) >= 2 && (word[0] == '"' || word[0] == '\'') && word[len(word)-1] == word[0] {
		return word[1 : len(word)-1]
	}
	return word
}
