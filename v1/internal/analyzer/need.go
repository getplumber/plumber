package analyzer

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/check"
)

type Read func(ctx context.Context) error

func Fetch(ctx context.Context, log zerolog.Logger, analyzer string, controls []check.Control, reads map[string]Read) []check.Control {
	var mu sync.Mutex
	failed := map[string]error{}
	fail := func(name string, err error) {
		mu.Lock()
		defer mu.Unlock()
		failed[name] = err
	}
	var wg sync.WaitGroup
	for _, n := range check.Needs(controls...) {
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
	kept := []check.Control{}
	for _, c := range controls {
		c.Checks = slices.DeleteFunc(slices.Clone(c.Checks), func(ck check.Check) bool {
			i := slices.IndexFunc(ck.Needs, func(n check.Need) bool { return !n.Optional && failed[n.Name] != nil })
			if i < 0 {
				return false
			}
			skipped[ck.Needs[i].Name] = append(skipped[ck.Needs[i].Name], c.Name+"."+ck.Name)
			return true
		})
		if len(c.Checks) > 0 {
			kept = append(kept, c)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(failed)) {
		if checks := skipped[name]; len(checks) > 0 {
			log.Warn().Msgf("%s: %s isn't read (%v), so these checks don't run: %s", analyzer, name, failed[name], strings.Join(checks, ", "))
		} else {
			log.Warn().Msgf("%s: %s isn't read: %v", analyzer, name, failed[name])
		}
	}
	return kept
}
