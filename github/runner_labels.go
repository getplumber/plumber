package github

import (
	"strings"

	"github.com/getplumber/plumber/internal/ir"
)

// parseGitHubRunnerLabels reads a job's `runs-on:` value into the labels it asks for, as
// written, each flagged when it holds a `${{ ... }}` expression, and the runner group of
// the object form. Unlike parseGitHubRunsOn, an expression in one label never drops the
// others: `[runs-on=${{ github.run_id }}, runner=2cpu]` keeps both. The forms read:
//
//   - a string: one label, or the on-demand runner form
//     `runs-on=${{ github.run_id }}/runner=2cpu`, split at each `/` outside an expression
//     when every segment is key=value (splitKeyValueLabels);
//   - a list of strings: one label per element, a non-string element skipped;
//   - an object: `group:` (a string) and `labels:` (a string or a list).
//
// Blank labels are dropped. A value of any other shape asks for nothing.
func parseGitHubRunnerLabels(v any) (labels []ir.RunnerLabel, group string, groupExpression bool) {
	switch t := v.(type) {
	case string:
		return runnerLabels(splitKeyValueLabels(t)), "", false
	case []any:
		return runnerLabels(anyStrings(t)), "", false
	case map[any]any, map[string]any:
		m := stringKeyed(t)
		if g, ok := m["group"].(string); ok {
			group = strings.TrimSpace(g)
			groupExpression = strings.Contains(group, "${{")
		}
		switch l := m["labels"].(type) {
		case string:
			labels = runnerLabels([]string{l})
		case []any:
			labels = runnerLabels(anyStrings(l))
		}
		return labels, group, groupExpression
	}
	return nil, "", false
}

// runnerLabels flags each trimmed, non-blank label that holds an expression.
func runnerLabels(raw []string) []ir.RunnerLabel {
	var out []ir.RunnerLabel
	for _, s := range raw {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, ir.RunnerLabel{Label: s, Expression: strings.Contains(s, "${{")})
		}
	}
	return out
}

// splitKeyValueLabels splits the single-string form on-demand runners accept
// (`runs-on=${{ github.run_id }}/runner=2cpu-linux-x64`) at each `/` outside a `${{ }}`
// expression, when every segment is key=value (a non-empty key before an `=`). Any other
// string is one label, kept whole: a `/` in a plain label is part of it.
func splitKeyValueLabels(s string) []string {
	var segments []string
	start, depth := 0, 0
	for i := 0; i < len(s); i++ {
		switch {
		case strings.HasPrefix(s[i:], "${{"):
			depth++
			i += 2
		case depth > 0 && strings.HasPrefix(s[i:], "}}"):
			depth--
			i++
		case depth == 0 && s[i] == '/':
			segments = append(segments, s[start:i])
			start = i + 1
		}
	}
	segments = append(segments, s[start:])
	if len(segments) == 1 {
		return segments
	}
	for _, seg := range segments {
		if eq := strings.IndexByte(seg, '='); eq <= 0 || strings.Contains(seg[:eq], "${{") {
			return []string{s}
		}
	}
	return segments
}

// anyStrings keeps the string elements of a YAML list, in order.
func anyStrings(items []any) []string {
	var out []string
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// stringKeyed returns a YAML mapping with its string keys, whichever map type the decoder
// produced.
func stringKeyed(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			if ks, ok := k.(string); ok {
				out[ks] = val
			}
		}
		return out
	}
	return nil
}
