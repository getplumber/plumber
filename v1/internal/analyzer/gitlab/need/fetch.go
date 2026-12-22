package need

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type Read func(ctx context.Context) error

func Fetch(ctx context.Context, log zerolog.Logger, controls []check.Control, reads map[string]Read, notRun func(name string, err error)) []check.Control {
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
			fail(n.Name, fmt.Errorf("%s has no read for it", config.AnalyzerGitLab))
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
			notRun(c.Name+"."+ck.Name, failed[ck.Needs[i].Name])
			return true
		})
		if len(c.Checks) > 0 {
			kept = append(kept, c)
		}
	}
	for _, missing := range slices.Sorted(maps.Keys(failed)) {
		if checks := skipped[missing]; len(checks) > 0 {
			log.Warn().Msgf("%s: %s isn't read (%v), so these checks don't run: %s", config.AnalyzerGitLab, missing, failed[missing], strings.Join(checks, ", "))
		} else {
			log.Warn().Msgf("%s: %s isn't read: %v", config.AnalyzerGitLab, missing, failed[missing])
		}
	}
	return kept
}
