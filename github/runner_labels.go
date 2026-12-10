package github

import (
	"fmt"
	"sort"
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
//     when every segment is key=value (splitKeyValueLabels), each segment keeping the
//     string as written (Written);
//   - a list of strings: one label per element, a non-string element skipped;
//   - an object: `group:` (a string) and `labels:` (a string or a list).
//
// Blank labels are dropped. A value of any other shape asks for nothing.
func parseGitHubRunnerLabels(v any) (labels []ir.RunnerLabel, group string, groupExpression bool) {
	switch t := v.(type) {
	case string:
		segments := splitKeyValueLabels(t)
		labels = runnerLabels(segments)
		if len(segments) > 1 {
			for i := range labels {
				labels[i].Written = strings.TrimSpace(t)
			}
		}
		return labels, "", false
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

// runnerMatrix expands a job's runs-on labels and group once per combination of its matrix
// when they read `${{ matrix.KEY }}`: each matrix value is written in, a combination without
// a value for a key it reads keeps the expression, and a label holding another expression
// keeps it too. Each combination carries only the matrix values its runner reads, so
// combinations that ask for the same runner are listed once, sorted by their labels. Nil
// when the runner reads no matrix value, the matrix is computed at run time, or more than
// maxMatrixCombinations distinct runners would be listed.
func runnerMatrix(labels []ir.RunnerLabel, group string, section map[string]any) []ir.RunnerCombination {
	reads := matrixValueExpr.MatchString(group)
	for _, l := range labels {
		reads = reads || matrixValueExpr.MatchString(l.Label)
	}
	if !reads {
		return nil
	}
	combos := matrixCombinations(section)
	if len(combos) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []ir.RunnerCombination
	for _, combo := range combos {
		used := map[string]string{}
		expand := func(s string) string {
			return matrixValueExpr.ReplaceAllStringFunc(s, func(expr string) string {
				key := matrixValueExpr.FindStringSubmatch(expr)[1]
				v, ok := combo[key]
				if !ok {
					return expr
				}
				used[key] = v
				return v
			})
		}
		rc := ir.RunnerCombination{Group: expand(group)}
		rc.GroupExpression = strings.Contains(rc.Group, "${{")
		for _, l := range labels {
			s := expand(l.Label)
			rc.Labels = append(rc.Labels, ir.RunnerLabel{Label: s, Expression: strings.Contains(s, "${{"), Written: expand(l.Written)})
		}
		rc.Matrix = used
		key := fmt.Sprint(rc.Group, rc.Labels)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, rc)
	}
	if len(out) > maxMatrixCombinations {
		return nil
	}
	sort.SliceStable(out, func(a, b int) bool {
		return fmt.Sprint(out[a].Labels, out[a].Group) < fmt.Sprint(out[b].Labels, out[b].Group)
	})
	return out
}
