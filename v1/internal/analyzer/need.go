package analyzer

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/policy"
)

type Read func(ctx context.Context) error

func Fetch(ctx context.Context, in Input, analyzer string, controls []policy.Control, reads map[string]Read) []policy.Control {
	var mu sync.Mutex
	failed := map[string]error{}
	var wg sync.WaitGroup
	for _, name := range needed(controls, in.Offline()) {
		read, ok := reads[name]
		if !ok {
			continue
		}
		wg.Go(func() {
			if err := read(ctx); err != nil {
				mu.Lock()
				failed[name] = err
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	skipped := map[string][]string{}
	var kept []policy.Control
	var optional []string
	for _, c := range controls {
		i := slices.IndexFunc(c.Needs, func(n policy.Need) bool { return !n.Optional && failed[n.Name] != nil })
		if i >= 0 {
			skipped[c.Needs[i].Name] = append(skipped[c.Needs[i].Name], c.Name)
			continue
		}
		kept = append(kept, c)
		for _, n := range c.Needs {
			if failed[n.Name] != nil && !slices.Contains(optional, n.Name) {
				optional = append(optional, n.Name)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(skipped)) {
		in.Log.Warn().Msgf("%s: %s isn't read (%v), so these controls don't run: %s", analyzer, name, failed[name], strings.Join(skipped[name], ", "))
	}
	for _, name := range optional {
		in.Log.Warn().Msgf("%s: %s isn't read: %v", analyzer, name, failed[name])
	}
	return kept
}

func needed(controls []policy.Control, offline bool) []string {
	var names []string
	for _, c := range controls {
		for _, n := range c.Needs {
			if (n.Offline || !offline) && !slices.Contains(names, n.Name) {
				names = append(names, n.Name)
			}
		}
	}
	return names
}
