// Package refpattern tells whether a branch or tag pattern has wildcards, and gives the prefixes to search for.
package refpattern

import (
	"slices"
	"strings"
)

func Searches(patterns []string) []string {
	prefixes := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p == "" {
			continue
		}
		prefix := p
		if i := strings.IndexAny(p, special); i >= 0 {
			prefix = p[:i]
		}
		if prefix == "" {
			return []string{""}
		}
		prefixes = append(prefixes, prefix)
	}
	slices.Sort(prefixes)
	var out []string
	for _, p := range prefixes {
		if len(out) == 0 || !strings.HasPrefix(p, out[len(out)-1]) {
			out = append(out, p)
		}
	}
	return out
}
