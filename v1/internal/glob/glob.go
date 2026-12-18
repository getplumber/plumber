package glob

import (
	"errors"
	"unicode/utf8"
)

type Glob struct {
	tokens []token
}

type kind uint8

const (
	literal kind = iota
	anyOne
	star
	class
)

type token struct {
	kind   kind
	r      rune
	negate bool
	ranges []span
}

type span struct{ lo, hi rune }

var (
	errUnclosedClass     = errors.New("unclosed character class")
	errTrailingBackslash = errors.New("trailing backslash")
)

func Compile(pattern string) (*Glob, error) {
	g := &Glob{}
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '*':
			if n := len(g.tokens); n == 0 || g.tokens[n-1].kind != star {
				g.tokens = append(g.tokens, token{kind: star})
			}
			i++
		case '?':
			g.tokens = append(g.tokens, token{kind: anyOne})
			i++
		case '\\':
			if i+1 >= len(pattern) {
				return nil, errTrailingBackslash
			}
			r, size := utf8.DecodeRuneInString(pattern[i+1:])
			g.tokens = append(g.tokens, token{kind: literal, r: r})
			i += 1 + size
		case '[':
			tok, next, err := compileClass(pattern, i)
			if err != nil {
				return nil, err
			}
			g.tokens = append(g.tokens, tok)
			i = next
		default:
			r, size := utf8.DecodeRuneInString(pattern[i:])
			g.tokens = append(g.tokens, token{kind: literal, r: r})
			i += size
		}
	}
	return g, nil
}

func compileClass(pattern string, open int) (token, int, error) {
	tok := token{kind: class}
	j := open + 1
	if j < len(pattern) && (pattern[j] == '!' || pattern[j] == '^') {
		tok.negate = true
		j++
	}
	start := j
	if j < len(pattern) && pattern[j] == ']' {
		j++
	}
	for j < len(pattern) && pattern[j] != ']' {
		j++
	}
	if j >= len(pattern) {
		return token{}, 0, errUnclosedClass
	}
	body := []rune(pattern[start:j])
	for k := 0; k < len(body); k++ {
		lo := body[k]
		if k+2 < len(body) && body[k+1] == '-' {
			tok.ranges = append(tok.ranges, span{lo, body[k+2]})
			k += 2
			continue
		}
		tok.ranges = append(tok.ranges, span{lo, lo})
	}
	return tok, j + 1, nil
}

func (t *token) matches(r rune) bool {
	switch t.kind {
	case anyOne, star:
	case literal:
		return r == t.r
	case class:
		in := false
		for _, s := range t.ranges {
			if s.lo <= r && r <= s.hi {
				in = true
				break
			}
		}
		return in != t.negate
	}
	return true
}

func (g *Glob) Match(subject string) bool {
	toks := g.tokens
	pi, si := 0, 0
	last, lastSi := -1, 0
	for si < len(subject) {
		if pi < len(toks) && toks[pi].kind == star {
			last, lastSi = pi, si
			pi++
			continue
		}
		r, size := utf8.DecodeRuneInString(subject[si:])
		if pi < len(toks) && toks[pi].matches(r) {
			pi++
			si += size
			continue
		}
		if last < 0 {
			return false
		}
		_, skip := utf8.DecodeRuneInString(subject[lastSi:])
		lastSi += skip
		si = lastSi
		pi = last + 1
	}
	for pi < len(toks) && toks[pi].kind == star {
		pi++
	}
	return pi == len(toks)
}
