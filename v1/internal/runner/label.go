package runner

import (
	"regexp"
	"strings"
)

type label struct {
	text       string
	match      string
	expression bool
	prefix     string
	suffix     string
	probes     []string
	span       *regexp.Regexp
}

var probes = []string{"", "\x00\x00"}

func (d Dialect) label(text string) label {
	match := text
	if d.Fold {
		match = strings.ToLower(text)
	}
	l := label{text: text, match: match, prefix: match, suffix: match, span: d.Span}
	if locs := d.Span.FindAllStringIndex(match, -1); len(locs) > 0 {
		l.expression = true
		l.prefix = match[:locs[0][0]]
		l.suffix = match[locs[len(locs)-1][1]:]
		for _, v := range probes {
			l.probes = append(l.probes, d.Span.ReplaceAllLiteralString(match, v))
		}
	}
	return l
}

func (l label) matches(p pattern) bool {
	if !l.expression || l.span.MatchString(p.source) {
		return p.glob.Match(l.match)
	}
	for _, probe := range l.probes {
		if !p.glob.Match(probe) {
			return false
		}
	}
	return true
}

func (l label) couldMatch(p pattern) bool {
	if !l.expression || l.span.MatchString(p.source) {
		return false
	}
	pre, suf, whole := literalEnds(p.source)
	if whole {
		return strings.HasPrefix(p.source, l.prefix) && strings.HasSuffix(p.source, l.suffix) &&
			len(p.source) >= len(l.prefix)+len(l.suffix)
	}
	return compatible(l.prefix, pre, strings.HasPrefix) && compatible(l.suffix, suf, strings.HasSuffix)
}

func literalEnds(pattern string) (prefix, suffix string, whole bool) {
	first := strings.IndexAny(pattern, `*?[\`)
	if first < 0 {
		return pattern, pattern, true
	}
	last := strings.LastIndexAny(pattern, `*?]\`)
	suffix = pattern[last+1:]
	if pattern[last] == '\\' && last+1 < len(pattern) {
		suffix = pattern[last+2:]
	}
	return pattern[:first], suffix, false
}

func compatible(a, b string, has func(string, string) bool) bool {
	return has(a, b) || has(b, a)
}
