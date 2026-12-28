package analyzer

import (
	"errors"
	"io/fs"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/report"
)

func TestDegradedList(t *testing.T) {
	t.Parallel()
	type want struct {
		list []report.Degradation
	}
	tests := []struct {
		name    string
		nilList bool
		fill    func(d *Degraded)
		want    want
	}{
		{
			name: "checks first, then reads, each sorted, once",
			fill: func(d *Degraded) {
				var wg sync.WaitGroup
				wg.Go(func() { d.NotRead("the script b.sh", "permission denied") })
				wg.Go(func() { d.NotRun("gitlab.project.variables.protected", "missing right") })
				wg.Go(func() { d.NotRead("the resolved pipeline", "call failed (502)") })
				wg.Go(func() { d.NotRun("gitlab.project.variables.masked", "missing right") })
				wg.Go(func() { d.NotRun("gitlab.project.variables.masked", "missing right") })
				wg.Wait()
			},
			want: want{list: []report.Degradation{
				{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true},
				{Subject: "gitlab.project.variables.protected", Reason: "missing right", NotRun: true},
				{Subject: "the resolved pipeline", Reason: "call failed (502)"},
				{Subject: "the script b.sh", Reason: "permission denied"},
			}},
		},
		{name: "nothing", fill: func(*Degraded) {}},
		{name: "no list: nothing kept", nilList: true, fill: func(d *Degraded) { d.NotRun("x", "y"); d.NotRead("x", "y") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := &Degraded{}
			if tt.nilList {
				d = nil
			}
			tt.fill(d)
			assert.Equal(t, tt.want, want{list: d.List()})
		})
	}
}

func TestReason(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "a path error without its path", err: &fs.PathError{Op: "stat", Path: "/home/me/mise.toml", Err: errors.New("denied")}, want: "denied"},
		{name: "any other error", err: errors.New("not a regular file"), want: "not a regular file"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Reason(tt.err))
		})
	}
}
