package dataflow

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

var decodes = regexp.MustCompile(`^(--decode|-[a-zA-Z]*[dD][a-zA-Z]*)$`)

type Value struct {
	Text    string   `json:"text"`
	Inlined bool     `json:"inlined"`
	Sources []Source `json:"sources"`
}

type Write struct {
	File   string
	Line   int
	Values []Value
}

func (t *Tracer) Writes(job model.Job, s model.Step) (writes []Write, limit string) {
	w := t.walk()
	if w.exhausted(len(s.Run.Value)) {
		return nil, w.limit
	}
	in := t.job(job).inner("run", s.Env)
	in.script = parseScript(s.Run.Value)
	w.work += in.script.work
	if in.script.limit != "" {
		w.stopped("the script " + in.script.limit)
	}
	id := in.id
	for _, written := range in.script.writes {
		if len(in.script.assignments) > 0 {
			in.id, in.before = id+" "+strconv.Itoa(written.position), written.position
		}
		out := Write{File: written.file, Line: s.Run.LineAt(written.line), Values: []Value{}}
		for _, p := range written.values {
			v := Value{Text: "$" + p.variable, Sources: w.returned(w.pieces([]piece{p}, in), job, s)}
			if p.expression != "" {
				v.Text, v.Inlined = expression.OneLine(p.expression), true
			}
			if len(v.Sources) > 0 {
				out.Values = append(out.Values, v)
			}
		}
		writes = append(writes, out)
	}
	return writes, w.limit
}

type record struct {
	index int
	seen  map[piece]bool
}

func (r *reader) record(file string, s *syntax.Stmt, command string, args [][]piece, at place) {
	if slices.Contains(silent, command) || command == "grep" && slices.ContainsFunc(args, quiet) {
		return
	}
	values := r.mentions(s)
	var input []piece
	if at.input != nil && !slices.Contains(printers, command) {
		input = at.input()
		values = append(values, transformed(input, encoding(s))...)
	}
	r.position++
	line := r.line(s)
	key := file + " " + strconv.Itoa(line)
	found := r.recorded[key]
	if found == nil {
		found = &record{index: len(r.script.writes), seen: map[piece]bool{}}
		r.recorded[key] = found
		r.script.writes = append(r.script.writes, write{file: file, line: line, position: r.position})
	}
	delimited := r.delimited(file, command, args, input)
	written := &r.script.writes[found.index]
	for _, v := range values {
		if delimited(v) {
			v.transforms |= RandomlyDelimited
		}
		if !found.seen[v] {
			found.seen[v] = true
			written.values = append(written.values, v)
		}
	}
}

func quiet(option []piece) bool {
	text := literal(option)
	return text == "--quiet" || text == "--silent" || strings.HasPrefix(text, "-") && !strings.HasPrefix(text, "--") && strings.Contains(text, "q")
}

func (r *reader) delimited(file, command string, args [][]piece, input []piece) func(piece) bool {
	opened := r.delimiters[file] != nil
	printed, _ := prints(command, args, input)
	inside, outside := map[piece]bool{}, map[piece]bool{}
	for _, line := range lines(printed) {
		switch delimiter := r.delimiters[file]; {
		case delimiter == nil:
			for _, p := range line {
				outside[p] = true
			}
			if d := r.opening(line); d != nil {
				r.delimiters[file] = d
			}
		case slices.Equal(line, delimiter):
			delete(r.delimiters, file)
		default:
			for _, p := range line {
				inside[p] = true
			}
		}
	}
	throughout := opened && r.delimiters[file] != nil
	return func(p piece) bool { return !outside[p] && (inside[p] || throughout) }
}

func (r *reader) opening(line []piece) []piece {
	if len(line) != 2 || !strings.HasSuffix(line[0].literal, "<<") || strings.Contains(line[0].literal, "=") || line[1].variable == "" {
		return nil
	}
	random := slices.ContainsFunc(r.script.assignments[line[1].variable], func(a assignment) bool {
		return slices.ContainsFunc(a.value, func(p piece) bool { return p == piece{} || p == piece{variable: "RANDOM", transforms: p.transforms} })
	})
	if !random {
		return nil
	}
	return line[1:]
}

func (r *reader) mentions(node syntax.Node) []piece {
	var out []piece
	seen := map[piece]bool{}
	add := func(p piece) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	var visit func(n syntax.Node, encoded Transforms)
	visit = func(root syntax.Node, encoded Transforms) {
		syntax.Walk(root, func(n syntax.Node) bool {
			r.script.work++
			if r.script.work > maxScriptWork {
				return false
			}
			switch n := n.(type) {
			case *syntax.Stmt:
				if e := encoding(n); e != encoded && e != 0 {
					visit(n, e)
					return false
				}
			case *syntax.BinaryCmd:
				if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
					visit(n.X, encoded|encoding(n.Y))
					visit(n.Y, encoded)
					return false
				}
			case *syntax.ParamExp:
				if p := r.parameter(n)[:1]; len(p) == 1 && p[0].variable != "" && !slices.Contains(runnerFiles, p[0].variable) {
					p[0].transforms |= encoded
					add(p[0])
				}
				return !n.Length
			case *syntax.Lit:
				r.inlined(n.Value, add)
			case *syntax.SglQuoted:
				r.inlined(n.Value, add)
			}
			return true
		})
	}
	visit(node, 0)
	return out
}

func (r *reader) inlined(text string, add func(piece)) {
	if !strings.Contains(text, concealedPrefix) {
		return
	}
	for _, p := range r.restore(text) {
		if p.expression != "" && runnerFile([]piece{p}) == "" {
			add(p)
		}
	}
}

func transformed(pieces []piece, transforms Transforms) []piece {
	out := slices.Clone(pieces)
	for i := range out {
		if out[i].variable != "" {
			out[i].transforms |= transforms
		}
	}
	return slices.DeleteFunc(out, func(p piece) bool { return p.literal != "" || p == piece{} })
}

func extracted(pieces []piece) []piece {
	out := slices.Clone(pieces)
	for i := range out {
		if out[i].variable != "" || out[i].expression != "" {
			out[i].transforms |= Extracted
		}
	}
	return out
}

func encoding(s *syntax.Stmt) Transforms {
	c, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 || c.Args[0].Lit() != "base64" {
		return 0
	}
	if slices.ContainsFunc(c.Args[1:], func(a *syntax.Word) bool { return decodes.MatchString(a.Lit()) }) {
		return 0
	}
	return InBase64
}
