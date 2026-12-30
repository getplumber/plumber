package text

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/charmbracelet/lipgloss"
)

const (
	maxExcerpt = 100
	cut        = "…"
)

var quotedName = regexp.MustCompile("([Jj]ob )?`([^`]+)`")

type excerpt struct {
	before, marked, after string
}

func (e excerpt) text() string { return e.before + e.marked + e.after }

func newExcerpt(line string, about ...string) (excerpt, bool) {
	line = strings.TrimSpace(printable(strings.ReplaceAll(line, "\t", " ")))
	if line == "" {
		return excerpt{}, false
	}
	start, end := markedIn(line, about)
	return shorten(excerpt{before: line[:start], marked: line[start:end], after: line[end:]}), true
}

func markedIn(line string, about []string) (start, end int) {
	names := namesIn(about)
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	for _, name := range names {
		if at := indexWord(line, name); at >= 0 {
			return at, at + len(name)
		}
	}
	return len(line) - len(strings.TrimPrefix(line, "- ")), len(line)
}

func namesIn(texts []string) []string {
	var names []string
	for _, text := range texts {
		for _, found := range quotedName.FindAllStringSubmatch(text, -1) {
			if found[1] != "" {
				continue
			}
			for part := range strings.Lines(found[2]) {
				if name := printable(strings.TrimSpace(part)); name != "" {
					names = append(names, name)
				}
			}
		}
	}
	return names
}

func indexWord(line, name string) int {
	for from := 0; ; {
		at := strings.Index(line[from:], name)
		if at < 0 {
			return -1
		}
		start := from + at
		if !splitsWord(line, start) && !splitsWord(line, start+len(name)) {
			return start
		}
		_, size := utf8.DecodeRuneInString(line[start:])
		from = start + size
	}
}

func splitsWord(line string, at int) bool {
	before, _ := utf8.DecodeLastRuneInString(line[:at])
	after, _ := utf8.DecodeRuneInString(line[at:])
	return at > 0 && at < len(line) && isWord(before) && isWord(after)
}

func isWord(r rune) bool {
	return r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func shorten(e excerpt) excerpt {
	if lipgloss.Width(e.text()) <= maxExcerpt {
		return e
	}
	marked := []rune(e.marked)
	if len(marked) > maxExcerpt {
		return excerpt{before: "", marked: string(marked[:maxExcerpt]) + cut, after: ""}
	}
	room := maxExcerpt - len(marked)
	before, after := []rune(e.before), []rune(e.after)
	if len(before) > room/2 {
		before = append([]rune(cut), before[len(before)-room/2:]...)
	}
	if left := max(room-len(before), 0); len(after) > left {
		after = append(after[:left:left], []rune(cut)...)
	}
	return excerpt{before: string(before), marked: e.marked, after: string(after)}
}

func (e excerpt) underline() (bracket, tail string) {
	width := max(lipgloss.Width(e.marked), 1)
	middle := (width - 1) / 2
	bar := []rune(strings.Repeat("═", width))
	if width > 1 {
		bar[0], bar[width-1] = '╚', '╝'
	}
	bar[middle] = '╦'
	indent := strings.Repeat(" ", lipgloss.Width(e.before))
	return indent + string(bar), indent + strings.Repeat(" ", middle) + "╚═ "
}
