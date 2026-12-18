package analyzer

import (
	"context"
	"fmt"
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
	fail := func(name string, err error) {
		mu.Lock()
		defer mu.Unlock()
		failed[name] = err
	}
	var wg sync.WaitGroup
	for _, n := range needed(controls) {
		read, ok := reads[n.Name]
		switch {
		case ok:
			wg.Go(func() {
				if err := read(ctx); err != nil {
					fail(n.Name, err)
				}
			})
		case len(n.Paths) == 0:
			fail(n.Name, fmt.Errorf("%s has no read for it", analyzer))
		}
	}
	wg.Wait()
	skipped := map[string][]string{}
	kept := slices.DeleteFunc(slices.Clone(controls), func(c policy.Control) bool {
		i := slices.IndexFunc(c.Needs, func(n policy.Need) bool { return !n.Optional && failed[n.Name] != nil })
		if i < 0 {
			return false
		}
		skipped[c.Needs[i].Name] = append(skipped[c.Needs[i].Name], c.Name)
		return true
	})
	for _, name := range slices.Sorted(maps.Keys(failed)) {
		if controls := skipped[name]; len(controls) > 0 {
			in.Log.Warn().Msgf("%s: %s isn't read (%v), so these controls don't run: %s", analyzer, name, failed[name], strings.Join(controls, ", "))
		} else {
			in.Log.Warn().Msgf("%s: %s isn't read: %v", analyzer, name, failed[name])
		}
	}
	return kept
}

func needed(controls []policy.Control) []policy.Need {
	var needs []policy.Need
	for _, c := range controls {
		for _, n := range c.Needs {
			if !slices.ContainsFunc(needs, func(m policy.Need) bool { return m.Name == n.Name }) {
				needs = append(needs, n)
			}
		}
	}
	return needs
}
