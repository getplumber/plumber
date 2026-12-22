package need

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

func ctl(name string, needs ...check.Need) check.Control {
	on := control.Toggle{Enabled: true}
	return check.Control{Name: name, Checks: []check.Check{check.New("check", "p", on, func(any) (any, error) { return struct{}{}, nil }).Reads(needs...)}}
}

func checksOf(controls []check.Control) []string {
	var out []string
	for _, c := range controls {
		for _, ck := range c.Checks {
			out = append(out, c.Name+"."+ck.Name)
		}
	}
	return out
}

func TestFetch(t *testing.T) {
	t.Parallel()
	pipeline := check.Need{Name: "pipeline", Offline: true}
	vars := check.Need{Name: "variables"}
	prot := check.Need{Name: "protections"}
	container := ctl("container", pipeline, check.Optional(vars))
	functions := ctl("functions", pipeline)
	protection := ctl("protection", prot)
	approvals := ctl("approvals", prot)
	all := []check.Control{container, functions, protection, approvals}
	type want struct {
		controls []string
		reads    []string
		logs     string
		notRun   []string
	}
	tests := []struct {
		name     string
		controls []check.Control
		failed   map[string]error
		want     want
	}{
		{
			name:     "each need of the controls is read once",
			controls: all,
			want:     want{controls: checksOf(all), reads: []string{"pipeline", "protections", "variables"}},
		},
		{
			name:     "a need no control reads isn't read",
			controls: []check.Control{functions},
			want:     want{controls: checksOf([]check.Control{functions}), reads: []string{"pipeline"}},
		},
		{
			name:     "a required need fails: its checks don't run, the others do",
			controls: all,
			failed:   map[string]error{"protections": errors.New("403 Forbidden")},
			want: want{
				controls: checksOf([]check.Control{container, functions}),
				reads:    []string{"pipeline", "protections", "variables"},
				logs:     `{"level":"warn","message":"gitlab: protections isn't read (403 Forbidden), so these checks don't run: protection.check, approvals.check"}` + "\n",
				notRun:   []string{"protection.check: 403 Forbidden", "approvals.check: 403 Forbidden"},
			},
		},
		{
			name:     "an optional need fails: the check runs without it",
			controls: all,
			failed:   map[string]error{"variables": errors.New("timeout")},
			want: want{
				controls: checksOf(all),
				reads:    []string{"pipeline", "protections", "variables"},
				logs:     `{"level":"warn","message":"gitlab: variables isn't read: timeout"}` + "\n",
			},
		},
		{
			name:     "a need with no read and no path fails",
			controls: []check.Control{ctl("audit", check.Need{Name: "audit"})},
			want: want{
				logs:   `{"level":"warn","message":"gitlab: audit isn't read (gitlab has no read for it), so these checks don't run: audit.check"}` + "\n",
				notRun: []string{"audit.check: gitlab has no read for it"},
			},
		},
		{
			name:     "a need with no read, such as files the plan cloned",
			controls: []check.Control{ctl("container", check.Need{Name: "files", Paths: []string{"/ci/*"}, Offline: true})},
			want:     want{controls: []string{"container.check"}},
		},
		{
			name:     "every check fails",
			controls: []check.Control{functions},
			failed:   map[string]error{"pipeline": errors.New("boom")},
			want: want{
				reads:  []string{"pipeline"},
				logs:   `{"level":"warn","message":"gitlab: pipeline isn't read (boom), so these checks don't run: functions.check"}` + "\n",
				notRun: []string{"functions.check: boom"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var reads []string
			readOf := func(name string) Read {
				return func(context.Context) error {
					mu.Lock()
					defer mu.Unlock()
					reads = append(reads, name)
					return tt.failed[name]
				}
			}
			var logs bytes.Buffer
			var notRun []string
			got := Fetch(t.Context(), zerolog.New(&logs), tt.controls, map[string]Read{
				"pipeline": readOf("pipeline"), "variables": readOf("variables"), "protections": readOf("protections"),
			}, func(check string, err error) { notRun = append(notRun, check+": "+err.Error()) })
			assert.Equal(t, tt.want.controls, checksOf(got))
			assert.ElementsMatch(t, tt.want.reads, reads)
			assert.Equal(t, tt.want.logs, logs.String())
			assert.ElementsMatch(t, tt.want.notRun, notRun)
		})
	}
}
