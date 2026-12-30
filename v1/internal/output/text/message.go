package text

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/report"
)

func AcceptScore(s report.Score) string {
	note := fmt.Sprintf("(or --min-score %d)", s.Points)
	if s.Grade == config.GradeE {
		note = "(which accepts any score)"
	}
	return fmt.Sprintf(`to accept this score, run with --min-score %s %s, or set it in .plumber.yaml:
    analyze:
      min_score: %s`, s.Grade, note, s.Grade)
}

func Degraded(degraded []report.Degradation) string {
	notRun := 0
	width := 0
	for _, d := range degraded {
		if d.NotRun {
			notRun++
		}
		width = max(width, utf8.RuneCountInString(printable(d.Subject)))
	}
	var parts []string
	if notRun > 0 {
		parts = append(parts, Plural(notRun, "check", "checks")+" not run")
	}
	if failed := len(degraded) - notRun; failed > 0 {
		parts = append(parts, Plural(failed, "read", "reads")+" failed")
	}
	var b strings.Builder
	b.WriteString("degraded: " + strings.Join(parts, ", "))
	for _, d := range degraded {
		fmt.Fprintf(&b, "\n  %-*s  %s", width, printable(d.Subject), printable(d.Reason))
	}
	return b.String()
}

func Plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
			continue
		}
		b.WriteRune(r)
	}
	return strings.ReplaceAll(b.String(), "##[", "## [")
}

func plain(s string) string {
	return printable(strings.ReplaceAll(s, "`", ""))
}

func Unchecked(names []string) string {
	return "an attack path may be missing, because these checks are off in .plumber.yaml:\n  " +
		strings.Join(names, "\n  ") + "\n  set `enabled: true` under each name to turn it on"
}
