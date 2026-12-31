package dataflow

import (
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
)

func outsideStrings(script string) []bool {
	var outside []bool
	if len(script) > maxScriptLen {
		return make([]bool, len(expression.All(script)))
	}
	state := jsState{}
	from := 0
	for _, at := range expression.Pattern().FindAllStringIndex(script, -1) {
		state.read(script[from:at[0]])
		outside = append(outside, state.inCode() && !state.lost)
		if state.inCode() {
			state.last = jsValue
		}
		from = at[1]
	}
	return outside
}

const (
	jsBlock        = "{"
	jsTemplate     = "`"
	jsLineComment  = "//"
	jsBlockComment = "/*"
	jsRegex        = "/"
	jsRegexClass   = "/["
	jsValue        = "value"
)

var jsWord = regexp.MustCompile(`^[\w$]+`)

type jsState struct {
	open []string
	last string
	lost bool
}

func (s *jsState) inCode() bool {
	return s.top() == "" || s.top() == jsBlock
}

func (s *jsState) top() string {
	if len(s.open) == 0 {
		return ""
	}
	return s.open[len(s.open)-1]
}

func (s *jsState) push(kind string) {
	s.open = append(s.open, kind)
}

func (s *jsState) pop() {
	if s.top() != jsLineComment && s.top() != jsBlockComment {
		s.last = jsValue
	}
	s.open = slices.Delete(s.open, len(s.open)-1, len(s.open))
}

func (s *jsState) read(text string) {
	for text != "" {
		text = text[s.token(text):]
	}
}

func (s *jsState) token(text string) (length int) {
	switch top := s.top(); {
	case s.inCode():
		return s.code(text)
	case top == jsBlockComment:
		if strings.HasPrefix(text, "*/") {
			s.pop()
			return 2
		}
	case text[0] == '\n' && top != jsTemplate:
		s.pop()
	case top == jsLineComment:
	case text[0] == '\\' && len(text) > 1:
		return 2
	case top == jsTemplate && strings.HasPrefix(text, "${"):
		s.push(jsBlock)
		s.last = ""
		return 2
	case top+text[:1] == jsRegexClass:
		s.open[len(s.open)-1] = jsRegexClass
	case top+text[:1] == jsRegexClass+"]":
		s.open[len(s.open)-1] = jsRegex
	case text[:1] == top:
		s.pop()
	}
	return 1
}

func (s *jsState) code(text string) (length int) {
	for _, comment := range []string{jsLineComment, jsBlockComment} {
		if strings.HasPrefix(text, comment) {
			s.push(comment)
			return 2
		}
	}
	if word := jsWord.FindString(text); word != "" {
		s.last = word
		return len(word)
	}
	switch text[0] {
	case ' ', '\t', '\r', '\n':
		return 1
	case '"', '\'', '`':
		s.push(text[:1])
		return 1
	case '/':
		s.slash(text)
		return 1
	case '{':
		s.push(jsBlock)
	case '}':
		if s.top() == jsBlock {
			s.pop()
		}
	}
	if (text[0] == '+' || text[0] == '-') && strings.HasPrefix(text[1:], text[:1]) {
		s.last = ")"
		return 2
	}
	s.last = text[:1]
	return 1
}

func (s *jsState) slash(text string) {
	line, _, _ := strings.Cut(text[1:], "\n")
	switch {
	case s.last == ")" || s.last == "}":
		end := strings.LastIndex(line, "/")
		s.lost = s.lost || end > 0 && strings.ContainsAny(line[:end], "\"'`{}[\\")
	case startsExpression(s.last):
		s.push(jsRegex)
		return
	}
	s.last = "/"
}

func startsExpression(last string) bool {
	if last == "" || !jsWord.MatchString(last) {
		return last != "]"
	}
	return slices.Contains([]string{"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "await", "yield"}, last)
}
