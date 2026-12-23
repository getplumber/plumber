//go:build cli && corpus

package corpus

import (
	"fmt"
	"maps"
	"slices"
)

type difference struct {
	key       string
	reference int
	candidate int
}

func (d difference) format(p pair) string {
	return fmt.Sprintf("%s:\n  %s: %d\n  %s: %d", d.key, p.reference.name, d.reference, p.candidate.name, d.candidate)
}

func diffKeys(ref, cand map[string]int) []difference {
	all := maps.Clone(ref)
	maps.Copy(all, cand)
	var diffs []difference
	for _, k := range slices.Sorted(maps.Keys(all)) {
		if ref[k] != cand[k] {
			diffs = append(diffs, difference{key: k, reference: ref[k], candidate: cand[k]})
		}
	}
	return diffs
}
