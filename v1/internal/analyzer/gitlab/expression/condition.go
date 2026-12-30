// Package expression decides whether the condition of a GitLab CI rule can hold inside or outside a merge request pipeline.
package expression

import (
	"regexp"
	"slices"
	"strings"
)

const (
	maxLen   = 2000
	maxDepth = 50
	own      = "\x00"

	mergeRequest = "merge_request_event"
	otherSource  = own + "source"
)

type Truth int8

const (
	False Truth = iota - 1
	Unknown
	True
)

var token = regexp.MustCompile(`\$\{?\w+\}?|"[^"]*"|'[^']*'|/(?:\\.|[^/\\])+/[a-z]*|\w+|==|!=|=~|!~|&&|\|\||\S`)

var alwaysSet = []string{"CI_DEFAULT_BRANCH", "CI_COMMIT_REF_NAME", "CI_COMMIT_REF_SLUG", "CI_COMMIT_SHA", "CI_PROJECT_NAME", "CI_PROJECT_NAMESPACE"}

var otherSources = []string{
	"api", "chat", "external", "external_pull_request_event", "ondemand_dast_scan", "ondemand_dast_validation", "parent_pipeline", "pipeline",
	"push", "schedule", "security_orchestration_policy", "trigger", "web", "webide",
}

type kind int8

const (
	unread kind = iota
	null
	present
	known
)

type value struct {
	kind kind
	text string
}

func InMergeRequest(condition string) Truth {
	return evaluate(condition, inside)
}

func OutsideMergeRequest(condition string) Truth {
	return evaluate(condition, outside)
}

func evaluate(condition string, variable func(name string) value) Truth {
	if strings.TrimSpace(condition) == "" {
		return True
	}
	if len(condition) > maxLen {
		return Unknown
	}
	c := parser{tokens: token.FindAllString(condition, -1), variable: variable}
	result := c.either()
	if c.failed || c.peek() != "" {
		return Unknown
	}
	return result
}

type parser struct {
	tokens []string
	depth  int
	failed bool

	variable func(name string) value
}

func (c *parser) peek() string {
	if len(c.tokens) == 0 {
		return ""
	}
	return c.tokens[0]
}

func (c *parser) next() string {
	t := c.peek()
	if t != "" {
		c.tokens = c.tokens[1:]
	}
	return t
}

func (c *parser) accept(want string) bool {
	if c.peek() != want {
		return false
	}
	c.next()
	return true
}

func (c *parser) either() Truth {
	result := c.both()
	for c.accept("||") {
		result = max(result, c.both())
	}
	return result
}

func (c *parser) both() Truth {
	result := c.one()
	for c.accept("&&") {
		result = min(result, c.one())
	}
	return result
}

func (c *parser) one() Truth {
	c.depth++
	defer func() { c.depth-- }()
	if c.depth > maxDepth {
		c.failed = true
		return Unknown
	}
	if c.accept("(") {
		result := c.either()
		c.failed = c.failed || !c.accept(")")
		return result
	}
	left := c.value()
	switch c.peek() {
	case "==":
		c.next()
		return equal(left, c.value())
	case "!=":
		c.next()
		return -equal(left, c.value())
	case "=~":
		c.next()
		return matches(left, c.next())
	case "!~":
		c.next()
		return -matches(left, c.next())
	}
	return filled(left)
}

func (c *parser) value() value {
	t := c.next()
	switch {
	case t == "null":
		return value{kind: null}
	case len(t) > 1 && (t[0] == '"' || t[0] == '\''):
		return value{kind: known, text: t[1 : len(t)-1]}
	case strings.HasPrefix(t, "$") && len(t) > 1:
		return c.variable(strings.Trim(t, "${}"))
	}
	c.failed = true
	return value{}
}

func outside(name string) value {
	switch {
	case name == "CI_PIPELINE_SOURCE":
		return value{kind: known, text: otherSource}
	case strings.HasPrefix(name, "CI_MERGE_REQUEST_"):
		return value{kind: null}
	case slices.Contains(alwaysSet, name):
		return value{kind: present}
	}
	return value{}
}

func inside(name string) value {
	switch name {
	case "CI_PIPELINE_SOURCE":
		return value{kind: known, text: mergeRequest}
	case "CI_COMMIT_BRANCH", "CI_COMMIT_TAG":
		return value{kind: null}
	case "CI_MERGE_REQUEST_LABELS", "CI_MERGE_REQUEST_MILESTONE", "CI_MERGE_REQUEST_ASSIGNEES", "CI_MERGE_REQUEST_DESCRIPTION",
		"CI_MERGE_REQUEST_APPROVED", "CI_MERGE_REQUEST_SOURCE_BRANCH_SHA", "CI_MERGE_REQUEST_TARGET_BRANCH_SHA":
		return value{}
	}
	if slices.Contains(alwaysSet, name) {
		return value{kind: present}
	}
	for _, field := range []string{"ID", "PATH", "URL"} {
		switch name {
		case "CI_MERGE_REQUEST_SOURCE_PROJECT_" + field:
			return value{kind: known, text: own + "fork"}
		case "CI_PROJECT_" + field, "CI_MERGE_REQUEST_PROJECT_" + field:
			return value{kind: known, text: own + "project"}
		}
	}
	if strings.HasPrefix(name, "CI_MERGE_REQUEST_") {
		return value{kind: present}
	}
	return value{}
}

func filled(v value) Truth {
	switch v.kind {
	case null:
		return False
	case present:
		return True
	case known:
		return truthOf(v.text != "")
	case unread:
	}
	return Unknown
}

func equal(left, right value) Truth {
	kinds := []kind{left.kind, right.kind}
	switch {
	case slices.Contains(kinds, unread):
		return Unknown
	case slices.Contains(kinds, null):
		return truthOf(left.kind == right.kind)
	case slices.Contains([]string{left.text + right.text, right.text + left.text}, otherSource+mergeRequest):
		return False
	case slices.Contains(kinds, present), strings.HasPrefix(left.text, own) != strings.HasPrefix(right.text, own):
		return Unknown
	}
	return truthOf(left.text == right.text)
}

func matches(left value, pattern string) Truth {
	end := strings.LastIndex(pattern, "/")
	switch {
	case left.kind == null:
		return False
	case left.kind != known || strings.HasPrefix(left.text, own) && left.text != otherSource || end < 1:
		return Unknown
	}
	flags := strings.Trim(pattern[end+1:], "u")
	if flags != "" {
		flags = "(?" + flags + ")"
	}
	re, err := regexp.Compile(flags + pattern[1:end])
	if err != nil {
		return Unknown
	}
	if left.text != otherSource {
		return truthOf(re.MatchString(left.text))
	}
	matching := 0
	for _, source := range otherSources {
		if re.MatchString(source) {
			matching++
		}
	}
	switch matching {
	case 0:
		return False
	case len(otherSources):
		return True
	}
	return Unknown
}

func truthOf(b bool) Truth {
	if b {
		return True
	}
	return False
}
