package analyzer

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"slices"
	"sync"

	"github.com/getplumber/plumber/v1/internal/report"
)

type Degraded struct {
	mu  sync.Mutex
	set map[report.Degradation]struct{}
}

func (d *Degraded) NotRun(check, reason string) {
	d.add(report.Degradation{Subject: check, Reason: reason, NotRun: true})
}

func (d *Degraded) NotRead(what, reason string) {
	d.add(report.Degradation{Subject: what, Reason: reason})
}

func (d *Degraded) add(x report.Degradation) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.set == nil {
		d.set = map[report.Degradation]struct{}{}
	}
	d.set[x] = struct{}{}
}

func (d *Degraded) List() []report.Degradation {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.set) == 0 {
		return nil
	}
	return slices.SortedFunc(maps.Keys(d.set), func(a, b report.Degradation) int {
		if a.NotRun != b.NotRun {
			if a.NotRun {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Reason, b.Reason))
	})
}

func Reason(err error) string {
	if e, ok := errors.AsType[*fs.PathError](err); ok {
		return e.Err.Error()
	}
	return err.Error()
}
