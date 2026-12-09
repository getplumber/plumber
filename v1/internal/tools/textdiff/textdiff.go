// Package textdiff holds what the tools that compare v0 with v1 share: the
// line diff of two texts, with long runs of unchanged lines collapsed, and
// the sorting of keys into changed, new, identical and gone, with the check
// that each change has a note.
package textdiff

import (
	"fmt"
	"slices"
	"strings"
)

// Write writes the line diff of old and cur in a Markdown diff block, one
// line each as "<op> <text>" with trailing spaces trimmed, and every run of
// more than 2*context unchanged lines collapsed to its first and last
// context lines.
func Write(b *strings.Builder, old, cur string) {
	b.WriteString("```diff\n")
	for _, l := range collapse(diffLines(lines(old), lines(cur))) {
		b.WriteString(strings.TrimRight(fmt.Sprintf("%c %s", l.op, l.text), " ") + "\n")
	}
	b.WriteString("```\n")
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// line is one line of a diff: op is ' ' (in both), '-' (old only) or '+'
// (new only), or '…' for a run of unchanged lines left out.
type line struct {
	op   rune
	text string
}

// diffLines returns the line diff of a and b, from their longest common
// subsequence. Inputs are small, so the quadratic table is fine.
func diffLines(a, b []string) []line {
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i, ai := range slices.Backward(a) {
		for j, bj := range slices.Backward(b) {
			if ai == bj {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []line
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		switch {
		case a[i] == b[j]:
			out = append(out, line{' ', a[i]})
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			out = append(out, line{'-', a[i]})
			i++
		default:
			out = append(out, line{'+', b[j]})
			j++
		}
	}
	for ; i < len(a); i++ {
		out = append(out, line{'-', a[i]})
	}
	for ; j < len(b); j++ {
		out = append(out, line{'+', b[j]})
	}
	return out
}

// context is the number of unchanged lines kept around a change.
const context = 2

// collapse replaces a run of unchanged lines longer than 2*context with its
// first and last context lines around a '…' line.
func collapse(diff []line) []line {
	var out []line
	for i := 0; i < len(diff); {
		if diff[i].op != ' ' {
			out = append(out, diff[i])
			i++
			continue
		}
		j := i
		for j < len(diff) && diff[j].op == ' ' {
			j++
		}
		if run := diff[i:j]; len(run) > 2*context+1 {
			out = append(out, run[:context]...)
			out = append(out, line{'…', fmt.Sprintf("%d unchanged lines", len(run)-2*context)})
			out = append(out, run[len(run)-context:]...)
		} else {
			out = append(out, run...)
		}
		i = j
	}
	return out
}
