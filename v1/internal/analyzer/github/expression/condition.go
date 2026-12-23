package expression

import (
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
