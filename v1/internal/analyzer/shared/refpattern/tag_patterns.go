package refpattern

import "strings"

func TagPatterns(raw []string) []string {
	out := []string{}
	for _, p := range raw {
		if p = strings.TrimPrefix(p, "refs/tags/"); p != "" {
			out = append(out, p)
		}
	}
	return out
}
