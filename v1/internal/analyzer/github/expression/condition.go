package expression

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

const maxConditionLen = 21_000

type truth int8

const (
	isFalse truth = iota - 1
	unknown
	isTrue
)

func NeverTrue(condition string, inputs map[string]string) bool {
	if len(condition) > maxConditionLen {
		return false
	}
	if strings.Contains(condition, "${{") {
		if !strings.HasPrefix(condition, "${{") || !strings.HasSuffix(condition, "}}") {
			return false
		}
		condition = Unwrap(condition)
	}
	c := evaluator{tokens: token.FindAllString(condition, -1), inputs: inputs}
	return c.decide(c.not) == isFalse && !c.failed && c.peek() == ""
}

func InputName(ref string) (string, bool) {
	context, name, _ := strings.Cut(ref, ".")
	return strings.ToLower(name), strings.EqualFold(context, "inputs") && name != "" && !strings.ContainsAny(name, ".*")
}

func (p *parser) decide(operand func() truth) truth {
	every := func() truth {
		result := operand()
		for p.accept("&&") {
			result = min(result, operand())
		}
		return result
	}
	result := every()
	for p.accept("||") {
		result = max(result, every())
	}
	return result
}

func unquote(literal string) string {
	return strings.ReplaceAll(strings.TrimSuffix(literal[1:], "'"), "''", "'")
}

type evaluator struct {
	parser

	inputs map[string]string
	failed bool
}

func (c *evaluator) not() truth {
	c.depth++
	defer func() { c.depth-- }()
	switch {
	case c.failed || c.depth > MaxDepth:
		return c.fail()
	case c.accept("!"):
		if c.peek() != "(" {
			return c.fail()
		}
		return -c.not()
	case c.accept("("):
		result := c.decide(c.not)
		if !c.accept(")") {
			return c.fail()
		}
		return result
	}
	return c.comparison()
}

func (c *evaluator) fail() truth {
	c.failed = true
	return unknown
}

func (c *evaluator) comparison() truth {
	left, knownLeft := c.side()
	operator := c.next()
	right, knownRight := c.side()
	switch {
	case operator != "==" && operator != "!=":
		return c.fail()
	case !knownLeft || !knownRight:
		return unknown
	case strings.EqualFold(left, right) == (operator == "=="):
		return isTrue
	}
	return isFalse
}

func (c *evaluator) side() (value string, known bool) {
	t := c.next()
	if strings.HasPrefix(t, "'") {
		return unquote(t), true
	}
	if !name.MatchString(t) {
		c.fail()
		return "", false
	}
	input, ok := InputName(c.reference(t))
	if !ok {
		c.fail()
	}
	value, known = c.inputs[input]
	return value, known
}

var number = regexp.MustCompile(`^\d`)

const (
	Null      = "null"
	falseText = "false"
	own       = "\x00"
)

func Own(name string) string {
	return own + name
}

func Excludes(condition string, facts map[string]string) bool {
	if strings.Contains(condition, "${{") {
		inner := Unwrap(condition)
		if strings.TrimSpace(condition) != condition || inner == condition {
			return false
		}
		condition = inner
	}
	if len(condition) > maxConditionLen {
		return false
	}
	c := facter{tokens: token.FindAllString(condition, -1), facts: facts}
	return c.decide(c.not) == isFalse && !c.tooDeep && c.peek() == ""
}

var (
	choice = regexp.MustCompile(`(?s)^((?:[^|(]|\([^()]*\))*?)&&\s*'([^']*)'\s*\|\|\s*(.+)$`)
	quoted = regexp.MustCompile(`^'([^']*)'$`)
)

func Text(text string, facts map[string]string) (value string, known bool) {
	if !strings.Contains(text, "${{") {
		return text, true
	}
	left := Unwrap(text)
	for {
		if m := quoted.FindStringSubmatch(strings.TrimSpace(left)); m != nil {
			return m[1], true
		}
		m := choice.FindStringSubmatch(left)
		switch {
		case m == nil:
			return text, false
		case Excludes(m[1], facts), m[2] == "" && Excludes("!("+m[1]+")", facts):
			left = m[3]
		case Excludes("!("+m[1]+")", facts):
			return m[2], true
		default:
			return text, false
		}
	}
}

type facter struct {
	parser

	facts map[string]string
}

func (c *facter) not() truth {
	left, known := c.operand()
	operator := c.peek()
	if !slices.Contains(comparisons, operator) {
		return truthy(left, known)
	}
	c.next()
	right, knownRight := c.operand()
	switch {
	case !known || !knownRight:
		return unknown
	case operator == "==":
		return equal(left, right)
	case operator == "!=":
		return -equal(left, right)
	}
	return unknown
}

func (c *facter) operand() (value string, known bool) {
	c.depth++
	defer func() { c.depth-- }()
	if c.depth > MaxDepth {
		c.tooDeep = true
		return "", false
	}
	if c.accept("!") {
		return textOf(-truthy(c.operand()))
	}
	value, known, group := c.side()
	if known {
		return value, true
	}
	return textOf(group)
}

func textOf(t truth) (value string, known bool) {
	switch t {
	case isTrue:
		return "true", true
	case isFalse:
		return falseText, true
	default:
		return "", false
	}
}

func truthy(value string, known bool) truth {
	if !known {
		return unknown
	}
	return truthOf(value != "" && !strings.EqualFold(value, falseText) && value != "0" && value != Null)
}

func equal(left, right string) truth {
	if right == Null {
		left, right = right, left
	}
	switch {
	case left == Null && slices.Contains([]string{"", falseText, "0"}, right):
		return unknown
	case boolean(left) && numeric(right), boolean(right) && numeric(left):
		return unknown
	case left != Null && strings.HasPrefix(left, own) != strings.HasPrefix(right, own):
		return unknown
	}
	return truthOf(strings.EqualFold(left, right))
}

func boolean(text string) bool {
	return strings.EqualFold(text, "true") || strings.EqualFold(text, falseText)
}

func numeric(text string) bool {
	return text == "" || number.MatchString(text)
}

func truthOf(b bool) truth {
	if b {
		return isTrue
	}
	return isFalse
}

func (c *facter) side() (value string, known bool, group truth) {
	t := c.next()
	switch {
	case t == "(":
		group = c.decide(c.not)
		c.accept(")")
		return "", false, group
	case containsFold([]string{"'true'", "'false'"}, t):
		return t, true, unknown
	case strings.HasPrefix(t, "'"):
		return unquote(t), true, unknown
	case !name.MatchString(t):
		return t, number.MatchString(t), unknown
	case c.accept("("):
		return "", false, c.call(strings.ToLower(t))
	case containsFold(literals, t):
		return t, true, unknown
	}
	value, known = c.facts[strings.ToLower(c.reference(t))]
	return value, known, unknown
}

func (c *facter) call(function string) truth {
	arguments := c.tokens
	if text, search, ok := c.pair(); ok {
		switch function {
		case "contains":
			return truthOf(slices.ContainsFunc(text, func(s string) bool { return strings.Contains(s, search) }))
		case "startswith":
			return truthOf(strings.HasPrefix(text[0], search))
		case "endswith":
			return truthOf(strings.HasSuffix(text[0], search))
		}
	}
	c.tokens = arguments
	c.arguments()
	return unknown
}

func (c *facter) pair() (text []string, search string, ok bool) {
	first := c.next()
	if strings.EqualFold(first, "fromJSON") {
		c.accept("(")
		list := c.next()
		if !strings.HasPrefix(list, "'") || json.Unmarshal([]byte(strings.ToLower(unquote(list))), &text) != nil || !c.accept(")") {
			return nil, "", false
		}
		for i := range text {
			text[i] = own + text[i] + own
		}
	} else if value, known := c.text(first); known {
		text = []string{value}
	}
	if len(text) == 0 || !c.accept(",") {
		return nil, "", false
	}
	search, ok = c.text(c.next())
	if strings.EqualFold(first, "fromJSON") {
		ok = ok || search == Null
		search = own + search + own
	}
	return text, search, ok && c.accept(")")
}

func (c *facter) text(t string) (value string, known bool) {
	if strings.HasPrefix(t, "'") {
		return strings.ToLower(unquote(t)), true
	}
	if !name.MatchString(t) {
		return "", false
	}
	value, known = c.facts[strings.ToLower(c.reference(t))]
	return strings.ToLower(value), known && value != Null && !strings.HasPrefix(value, own)
}
