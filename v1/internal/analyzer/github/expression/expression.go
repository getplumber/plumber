// Package expression finds the ${{ }} expressions of a workflow and the values they can give.
package expression

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

const MaxDepth = 64

var (
	inText = regexp.MustCompile(`\$\{\{(?:'[^']*'|[^'])*?\}\}`)
	token  = regexp.MustCompile(`'(?:[^']|'')*'|[A-Za-z_][\w.*-]*|\.[\w.*-]+|\d[\w.]*|&&|\|\||[=!<>]=|\S`)
	name   = regexp.MustCompile(`^[A-Za-z_]`)

	inputName = regexp.MustCompile(`^[A-Za-z_][\w-]*$`)
)

var (
	comparisons = []string{"==", "!=", "<", ">", "<=", ">="}
	literals    = []string{"true", falseText, "null", "NaN", "Infinity"}
	contexts    = []string{"github", "env", "vars", "job", "jobs", "steps", "runner", "secrets", "strategy", "matrix", "needs", "inputs"}
	predicates  = []string{"contains", "startswith", "endswith", "success", "failure", "cancelled", "always"}
)

type Value struct {
	Ref     string
	InJSON  bool
	Decoded bool
	Wrapped bool
	Member  string
	Path    string
}

type Located struct {
	Text string
	Line int
}

func Locate(text string) []Located {
	var out []Located
	line, from := 1, 0
	for _, at := range inText.FindAllStringIndex(text, -1) {
		line += strings.Count(text[from:at[0]], "\n")
		out = append(out, Located{Text: text[at[0]:at[1]], Line: line})
		from = at[0]
	}
	return out
}

func Pattern() *regexp.Regexp {
	return inText
}

func ReplaceAll(text string, replace func(expression string) string) string {
	return inText.ReplaceAllStringFunc(text, replace)
}

func AsVariable(script string) string {
	return ReplaceAll(script, func(string) string { return "$EXPRESSION" })
}

func All(text string) []string {
	return inText.FindAllString(text, -1)
}

func OneLine(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

func Unwrap(text string) string {
	text = strings.TrimSpace(text)
	if inner, ok := strings.CutPrefix(text, "${{"); ok && len(All(text)) == 1 {
		if inner, ok = strings.CutSuffix(inner, "}}"); ok {
			return strings.TrimSpace(inner)
		}
	}
	return text
}

func Values(expression string) (values []Value, complete bool) {
	p := parser{tokens: token.FindAllString(Unwrap(expression), -1)}
	values = p.or()
	rank := func(v Value) int {
		rank := 0
		for i, set := range []bool{v.Wrapped, v.Decoded, v.InJSON} {
			if set {
				rank |= 1 << i
			}
		}
		return rank
	}
	slices.SortFunc(values, func(a, b Value) int {
		return cmp.Or(strings.Compare(a.Ref, b.Ref), cmp.Compare(rank(a), rank(b)), strings.Compare(a.Member, b.Member), strings.Compare(a.Path, b.Path))
	})
	return slices.Compact(values), !p.tooDeep
}

func References(text string) []string {
	var out []string
	for _, e := range All(text) {
		p := parser{tokens: token.FindAllString(Unwrap(e), -1)}
		for t := p.next(); t != ""; t = p.next() {
			if !name.MatchString(t) {
				continue
			}
			if ref := p.member(t); strings.Contains(ref, ".") || p.peek() != "(" && containsFold(contexts, ref) {
				out = append(out, ref)
			}
		}
	}
	return out
}

type parser struct {
	tokens  []string
	depth   int
	tooDeep bool
}

func (p *parser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

func (p *parser) next() string {
	t := p.peek()
	if t != "" {
		p.tokens = p.tokens[1:]
	}
	return t
}

func (p *parser) accept(want string) bool {
	if p.peek() != want {
		return false
	}
	p.next()
	return true
}

func (p *parser) or() []Value {
	refs := p.and()
	for p.accept("||") {
		refs = append(refs, p.and()...)
	}
	return refs
}

func (p *parser) and() []Value {
	refs := p.operand()
	for p.accept("&&") {
		refs = p.operand()
	}
	return refs
}

func (p *parser) operand() []Value {
	refs := p.primary()
	if slices.Contains(comparisons, p.peek()) {
		refs = nil
	}
	p.skip()
	return refs
}

func (p *parser) skip() {
	open := 0
	for t := p.peek(); t != ""; t = p.peek() {
		switch t {
		case "(", "[":
			open++
		case ")", "]":
			if open == 0 {
				return
			}
			open--
		case "&&", "||", ",":
			if open == 0 {
				return
			}
		}
		p.next()
	}
}

func (p *parser) skipIndex() {
	for open := 1; open > 0; {
		switch p.next() {
		case "[":
			open++
		case "]":
			open--
		case "":
			return
		}
	}
}

func (p *parser) primary() []Value {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > MaxDepth {
		p.tooDeep = true
		return nil
	}
	switch t := p.next(); {
	case t == "!":
		p.primary()
	case t == "(":
		refs := p.or()
		p.accept(")")
		return refs
	case name.MatchString(t) && p.accept("("):
		refs := p.arguments()
		switch {
		case containsFold(predicates, t):
			return nil
		case strings.EqualFold(t, "toJSON"):
			for i := range refs {
				refs[i].InJSON, refs[i].Wrapped = true, false
			}
		case strings.EqualFold(t, "fromJSON"):
			p.decode(refs)
		default:
			for i := range refs {
				refs[i].Wrapped = true
			}
		}
		return refs
	case name.MatchString(t) && !containsFold(literals, t):
		return []Value{{Ref: p.reference(t)}}
	}
	return nil
}

func (p *parser) decode(refs []Value) {
	dotted := len(p.tokens) > 1 && p.tokens[0] == "[" && strings.Contains(p.tokens[1], ".")
	path := p.reference("")
	member, _, _ := strings.Cut(strings.TrimPrefix(path, "."), ".")
	for i, v := range refs {
		switch v {
		case Value{Ref: v.Ref}:
			refs[i].Path = path
			if !dotted && inputName.MatchString(member) {
				refs[i].Member = member
			}
		case Value{Ref: v.Ref, InJSON: true}:
			refs[i].Ref += path
		}
		refs[i].InJSON, refs[i].Decoded = false, true
	}
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, s) })
}

func (p *parser) arguments() []Value {
	refs := p.or()
	for p.accept(",") {
		refs = append(refs, p.or()...)
	}
	p.accept(")")
	return refs
}

func (p *parser) reference(start string) string {
	var ref strings.Builder
	ref.WriteString(start)
	for {
		switch {
		case p.accept("["):
			key := "*"
			if t := p.peek(); strings.HasPrefix(t, "'") {
				key = strings.Trim(t, "'")
			}
			p.skipIndex()
			ref.WriteString("." + key)
		case strings.HasPrefix(p.peek(), "."):
			ref.WriteString(p.next())
		default:
			return ref.String()
		}
	}
}

func (p *parser) member(start string) string {
	var ref strings.Builder
	ref.WriteString(start)
	for {
		switch {
		case len(p.tokens) > 2 && p.tokens[0] == "[" && strings.HasPrefix(p.tokens[1], "'") && p.tokens[2] == "]":
			ref.WriteString("." + strings.Trim(p.tokens[1], "'"))
			p.tokens = p.tokens[3:]
		case len(p.tokens) > 1 && p.tokens[0] == "." && name.MatchString(p.tokens[1]):
			ref.WriteString("." + p.tokens[1])
			p.tokens = p.tokens[2:]
		case strings.HasPrefix(p.peek(), ".") && p.peek() != ".":
			ref.WriteString(p.next())
		default:
			return ref.String()
		}
	}
}
