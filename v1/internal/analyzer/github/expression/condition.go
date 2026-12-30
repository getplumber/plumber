package expression

import (
	"regexp"
	"slices"
	"strings"
)

const maxConditionLen = 1000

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
	return c.or() == isFalse && !c.failed && c.peek() == ""
}

func InputName(ref string) (string, bool) {
	context, name, _ := strings.Cut(ref, ".")
	return strings.ToLower(name), strings.EqualFold(context, "inputs") && name != "" && !strings.ContainsAny(name, ".*")
}

type evaluator struct {
	parser

	inputs map[string]string
	failed bool
}

func (c *evaluator) or() truth {
	result := c.and()
	for c.accept("||") {
		result = max(result, c.and())
	}
	return result
}

func (c *evaluator) and() truth {
	result := c.not()
	for c.accept("&&") {
		result = min(result, c.not())
	}
	return result
}

func (c *evaluator) not() truth {
	c.depth++
	defer func() { c.depth-- }()
	switch {
	case c.failed || c.depth > MaxDepth:
		return c.fail()
	case c.accept("!"):
		return -c.not()
	case c.accept("("):
		result := c.or()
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
	if text, ok := strings.CutPrefix(t, "'"); ok {
		return strings.ReplaceAll(strings.TrimSuffix(text, "'"), "''", "'"), true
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

const own = "\x00"

func Own(name string) string {
	return own + name
}

func Excludes(condition string, facts map[string]string) bool {
	condition = strings.TrimSpace(condition)
	if inner := Unwrap(condition); inner != condition {
		condition = inner
	} else if strings.Contains(condition, "${{") {
		return false
	}
	if len(condition) > maxConditionLen {
		return false
	}
	c := facter{tokens: token.FindAllString(condition, -1), facts: facts}
	return c.or() == isFalse && !c.tooDeep && c.peek() == ""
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

func (c *facter) or() truth {
	result := c.and()
	for c.accept("||") {
		result = max(result, c.and())
	}
	return result
}

func (c *facter) and() truth {
	result := c.not()
	for c.accept("&&") {
		result = min(result, c.not())
	}
	return result
}

func (c *facter) not() truth {
	c.depth++
	defer func() { c.depth-- }()
	if c.depth > MaxDepth {
		c.tooDeep = true
		return unknown
	}
	if c.accept("!") {
		return -c.not()
	}
	left, known, result := c.side()
	operator := c.peek()
	if !slices.Contains(comparisons, operator) {
		if known {
			return truthOf(left != "" && !strings.EqualFold(left, "false") && left != "0" && left != "null")
		}
		return result
	}
	c.next()
	right, knownRight, _ := c.side()
	decided := known && knownRight && strings.HasPrefix(left, own) == strings.HasPrefix(right, own)
	switch {
	case decided && operator == "==":
		return truthOf(strings.EqualFold(left, right))
	case decided && operator == "!=":
		return truthOf(!strings.EqualFold(left, right))
	}
	return unknown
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
		group = c.or()
		c.accept(")")
		return "", false, group
	case strings.HasPrefix(t, "'"):
		return strings.ReplaceAll(strings.TrimSuffix(t[1:], "'"), "''", "'"), true, unknown
	case !name.MatchString(t):
		return t, number.MatchString(t), unknown
	case c.accept("("):
		c.arguments()
		return "", false, unknown
	case containsFold(literals, t):
		return t, true, unknown
	}
	value, known = c.facts[strings.ToLower(c.reference(t))]
	return value, known, unknown
}
