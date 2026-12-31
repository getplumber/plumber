package analyzer

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/check"
)

type NeedReader func(ctx context.Context) error

func ReadNeeds(ctx context.Context, in Input, name string, controls []check.Control, reads map[string]NeedReader, reason func(error) string) ([]check.Control, error) {
	var mu sync.Mutex
	failed := map[string]error{}
	fail := func(need string, err error) {
		mu.Lock()
		defer mu.Unlock()
		failed[need] = err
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
			fail(n.Name, fmt.Errorf("%s has no read for it", name))
		}
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return DropUnread(in, name, controls, failed, reason), nil
}

func DropUnread(in Input, name string, controls []check.Control, failed map[string]error, reason func(error) string) []check.Control {
	skipped := map[string][]string{}
	kept := []check.Control{}
	for _, c := range controls {
		c.Checks = slices.DeleteFunc(slices.Clone(c.Checks), func(ck check.Check) bool {
			i := slices.IndexFunc(ck.Needs, func(n check.Need) bool { return !n.Optional && failed[n.Name] != nil })
			if i < 0 {
				return false
			}
			skipped[ck.Needs[i].Name] = append(skipped[ck.Needs[i].Name], c.Name+"."+ck.Name)
			in.Degraded.NotRun(name+"."+c.Name+"."+ck.Name, reason(failed[ck.Needs[i].Name]))
			return true
		})
		if len(c.Checks) > 0 {
			kept = append(kept, c)
		}
	}
	for _, missing := range slices.Sorted(maps.Keys(failed)) {
		if checks := skipped[missing]; len(checks) > 0 {
			in.Log.Warn().Msgf("%s: %s isn't read (%v), so these checks don't run: %s", name, missing, failed[missing], strings.Join(checks, ", "))
		} else if check.AnyReads(kept, check.Need{Name: missing}) {
			in.Log.Warn().Msgf("%s: %s isn't read: %v", name, missing, failed[missing])
		}
	}
	return kept
}
