package runner

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/getplumber/plumber/v1/internal/glob"
)

const (
	maxCombinations = 64
	maxLabelLen     = 1024
)

var openBracket = regexp.MustCompile(`\\?\[`)

type LabelSyntax struct {
	Variable       *regexp.Regexp
	MatrixVariable *regexp.Regexp
	Normalize      func(text string) string
	Split          func(text string) []string
	IgnoreCase     bool
	Counters       []string
}

type expansion int

const (
	overBudget expansion = iota
	asWritten
	expanded
)

type Selector struct {
	Labels  []string
	Group   string
	OneText bool
}

type ExpandedSelector struct {
	Labels  []Label           `json:"labels"`
	Written []Label           `json:"written"`
	Group   *Label            `json:"group,omitempty"`
	Matrix  map[string]string `json:"matrix"`
}

type Label struct {
	Text     string   `json:"text"`
	Match    string   `json:"match"`
	Variable bool     `json:"variable"`
	Values   []string `json:"values,omitempty"`
	Prefix   string   `json:"prefix"`
	Suffix   string   `json:"suffix"`
	Digits   string   `json:"digits,omitempty"`
}

type LabelPattern struct {
	Regex    string `json:"regex,omitempty"`
	Prefix   string `json:"prefix"`
	Suffix   string `json:"suffix"`
	Literal  bool   `json:"literal"`
	Variable bool   `json:"variable"`
	Github   bool   `json:"github_expression"`
}

func (s LabelSyntax) Requests(selector Selector, matrix []map[string]string, spend func(texts ...string) bool) (requests []ExpandedSelector, ok bool) {
	if !spend(selector.texts()...) {
		return nil, false
	}
	requests, result := s.combinations(selector, matrix, spend)
	if result == asWritten {
		requests = []ExpandedSelector{s.request(selector, map[string]string{})}
	}
	return requests, result != overBudget
}

func (s Selector) texts() []string {
	return append([]string{s.Group}, s.Labels...)
}

func (s LabelSyntax) combinations(selector Selector, matrix []map[string]string, spend func(texts ...string) bool) (requests []ExpandedSelector, result expansion) {
	names := s.matrixNames(selector)
	if len(names) == 0 {
		return nil, asWritten
	}
	read, seen := map[string]bool{}, map[string]bool{}
	set := false
	for _, combo := range matrix {
		combo = maps.Clone(combo)
		maps.DeleteFunc(combo, func(name, _ string) bool { return !names[name] })
		key := fmt.Sprintf("%q", combo)
		if read[key] {
			continue
		}
		read[key] = true
		values, used := s.expand(selector, combo)
		if key = fmt.Sprintf("%q", values.texts()); seen[key] {
			continue
		}
		seen[key] = true
		if len(seen) > maxCombinations {
			return nil, asWritten
		}
		if !spend(values.texts()...) {
			return nil, overBudget
		}
		set = set || len(used) > 0
		requests = append(requests, s.request(values, used))
	}
	if !set {
		return nil, asWritten
	}
	return requests, expanded
}

func (s LabelSyntax) matrixNames(selector Selector) map[string]bool {
	names := map[string]bool{}
	for _, text := range selector.texts() {
		for _, ref := range s.MatrixVariable.FindAllStringSubmatch(text, -1) {
			names[s.fold(strings.Join(ref[1:], ""))] = true
		}
	}
	return names
}

func (s LabelSyntax) expand(selector Selector, combo map[string]string) (values Selector, used map[string]string) {
	used = map[string]string{}
	expand := func(text string) string {
		read := map[string]string{}
		replaced := s.MatrixVariable.ReplaceAllStringFunc(text, func(ref string) string {
			name := strings.Join(s.MatrixVariable.FindStringSubmatch(ref)[1:], "")
			value, ok := combo[s.fold(name)]
			if !ok || len(value) > maxLabelLen {
				return ref
			}
			read[name] = value
			return value
		})
		if len(replaced) > maxLabelLen {
			return text
		}
		maps.Copy(used, read)
		return replaced
	}
	values = Selector{OneText: selector.OneText, Group: expand(selector.Group)}
	for _, text := range selector.Labels {
		values.Labels = append(values.Labels, expand(text))
	}
	return values, used
}

func (s LabelSyntax) request(selector Selector, matrix map[string]string) ExpandedSelector {
	labels, written := selector.Labels, []string(nil)
	if s.Split != nil && selector.OneText && len(labels) == 1 {
		if parts := s.Split(labels[0]); len(parts) > 1 {
			labels, written = parts, labels
		}
	}
	r := ExpandedSelector{Labels: s.labels(labels), Written: s.labels(written), Matrix: matrix}
	if selector.Group != "" {
		r.Group = new(s.label(selector.Group))
	}
	return r
}

func (s LabelSyntax) labels(texts []string) []Label {
	out := []Label{}
	for _, text := range texts {
		out = append(out, s.label(text))
	}
	return out
}

func (s LabelSyntax) label(text string) Label {
	text = s.normalize(text)
	match := s.fold(text)
	l := Label{Text: text, Match: match, Prefix: match, Suffix: match}
	locs := s.Variable.FindAllStringIndex(match, -1)
	if len(locs) == 0 {
		return l
	}
	l.Variable = true
	l.Values = []string{s.Variable.ReplaceAllLiteralString(match, ""), s.Variable.ReplaceAllLiteralString(match, "\x00\x00")}
	l.Prefix, l.Suffix = match[:locs[0][0]], match[locs[len(locs)-1][1]:]
	if len(locs) == 1 && slices.Contains(s.Counters, match[locs[0][0]:locs[0][1]]) {
		l.Digits = "(?s)^" + regexp.QuoteMeta(l.Prefix) + "[0-9]+" + regexp.QuoteMeta(l.Suffix) + "$"
	}
	return l
}

func (s LabelSyntax) patterns(globs []string) []LabelPattern {
	out := []LabelPattern{}
	for _, label := range globs {
		out = append(out, s.pattern(label))
	}
	return out
}

func (s LabelSyntax) pattern(label string) LabelPattern {
	label = s.fold(s.normalize(label))
	label = s.Variable.ReplaceAllStringFunc(label, func(variable string) string { return openBracket.ReplaceAllLiteralString(variable, `\[`) })
	expr, _ := glob.Regexp(label) //nolint:errcheck // internal/config refuses a pattern that isn't a glob, and the policy leaves out one without a regex
	p := LabelPattern{Regex: expr, Variable: s.Variable.MatchString(label), Github: strings.Contains(label, "${{")}
	p.Prefix, p.Suffix, p.Literal = literalEnds(label)
	return p
}

func (s LabelSyntax) normalize(text string) string {
	if s.Normalize == nil {
		return text
	}
	return s.Normalize(text)
}

func (s LabelSyntax) fold(text string) string {
	if s.IgnoreCase {
		return strings.ToLower(text)
	}
	return text
}

func literalEnds(pattern string) (prefix, suffix string, literal bool) {
	first, last := strings.IndexAny(pattern, `*?[\`), strings.LastIndexAny(pattern, `*?]\`)
	if first < 0 || last < first {
		return pattern, pattern, true
	}
	suffix = pattern[last+1:]
	if pattern[last] == '\\' {
		_, size := utf8.DecodeRuneInString(suffix)
		suffix = suffix[size:]
	}
	return pattern[:first], suffix, false
}
