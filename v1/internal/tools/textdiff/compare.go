package textdiff

import (
	"fmt"
	"maps"
	"slices"
)

// Classify sorts the keys of v0 and v1 into those whose value changed, those
// new in v1, those identical by equal, and those only in v0, each list
// sorted.
func Classify[V any](v0, v1 map[string]V, equal func(a, b V) bool) (changed, added, same, onlyV0 []string) {
	for _, k := range slices.Sorted(maps.Keys(v1)) {
		old, ok := v0[k]
		switch {
		case !ok:
			added = append(added, k)
		case equal(old, v1[k]):
			same = append(same, k)
		default:
			changed = append(changed, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(v0)) {
		if _, ok := v1[k]; !ok {
			onlyV0 = append(onlyV0, k)
		}
	}
	return changed, added, same, onlyV0
}

// CheckNotes fails when a key that changed or is new has no note, or a note
// names a key that is neither. Each tool keeps its notes in notes.go.
func CheckNotes(keys []string, notes map[string]string) error {
	var missing, stale []string
	for _, k := range keys {
		if notes[k] == "" {
			missing = append(missing, k)
		}
	}
	for k := range notes {
		if !slices.Contains(keys, k) {
			stale = append(stale, k)
		}
	}
	slices.Sort(stale)
	if len(missing) > 0 || len(stale) > 0 {
		return fmt.Errorf("notes.go: add a note for %v, remove the note for %v", missing, stale)
	}
	return nil
}
