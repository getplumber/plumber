package expression

import (
	"regexp"
	"slices"
	"strings"
)

const MaxDepth = 64

var (
	inText = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
	token  = regexp.MustCompile(`'(?:[^']|'')*'|[A-Za-z_][\w.*-]*|\.[\w.*-]+|\d[\w.]*|&&|\|\||[=!<>]=|\S`)
	name   = regexp.MustCompile(`^[A-Za-z_]`)
)

var (
	comparisons = []string{"==", "!=", "<", ">", "<=", ">="}
	literals    = []string{"true", "false", "null", "NaN", "Infinity"}
	predicates  = []string{"contains", "startswith", "endswith", "success", "failure", "cancelled", "always"}
)

func ReplaceAll(text string, replace func(expression string) string) string {
	return inText.ReplaceAllStringFunc(text, replace)
}

func All(text string) []string {
	return inText.FindAllString(text, -1)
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

func Values(expression string) (refs []string, complete bool) {
	p := parser{tokens: token.FindAllString(Unwrap(expression), -1)}
	refs = p.or()
	slices.Sort(refs)
	return slices.Compact(refs), !p.tooDeep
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

func (p *parser) or() []string {
	refs := p.and()
	for p.accept("||") {
		refs = append(refs, p.and()...)
	}
	return refs
}

func (p *parser) and() []string {
	refs := p.operand()
	for p.accept("&&") {
		refs = p.operand()
	}
	return refs
}

func (p *parser) operand() []string {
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

func (p *parser) primary() []string {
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
		if !containsFold(predicates, t) {
			return refs
		}
	case name.MatchString(t) && !containsFold(literals, t):
		return []string{p.reference(t)}
	}
	return nil
}

func containsFold(list []string, s string) bool {
	return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, s) })
}

func (p *parser) arguments() []string {
	refs := p.or()
	for p.accept(",") {
		refs = append(refs, p.or()...)
	}
	p.accept(")")
	return refs
}

func (p *parser) reference(ref string) string {
	for {
		switch {
		case p.accept("["):
			key := "*"
			if t := p.peek(); strings.HasPrefix(t, "'") {
				key = strings.Trim(t, "'")
			}
			p.skip()
			p.accept("]")
			ref += "." + key
		case strings.HasPrefix(p.peek(), "."):
			ref += p.next()
		default:
			return ref
		}
	}
}
