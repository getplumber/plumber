package analyzer

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/report"
)

func ctl(name string, needs ...check.Need) check.Control {
	return check.Control{Name: name, Checks: []check.Check{check.New("check", "p", on, func(any) (any, error) { return struct{}{}, nil }).WithNeeds(needs...)}}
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

func TestReadNeeds(t *testing.T) {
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
		notRun   []report.Degradation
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
				logs:     `{"level":"warn","message":"forge: protections isn't read (403 Forbidden), so these checks don't run: protection.check, approvals.check"}` + "\n",
				notRun:   []report.Degradation{{Subject: "forge.approvals.check", Reason: "why: 403 Forbidden", NotRun: true}, {Subject: "forge.protection.check", Reason: "why: 403 Forbidden", NotRun: true}},
			},
		},
		{
			name:     "an optional need fails: the check runs without it",
			controls: all,
			failed:   map[string]error{"variables": errors.New("timeout")},
			want: want{
				controls: checksOf(all),
				reads:    []string{"pipeline", "protections", "variables"},
				logs:     `{"level":"warn","message":"forge: variables isn't read: timeout"}` + "\n",
			},
		},
		{
			name:     "a need with no read and no path fails",
			controls: []check.Control{ctl("audit", check.Need{Name: "audit"})},
			want: want{
				logs:   `{"level":"warn","message":"forge: audit isn't read (forge has no read for it), so these checks don't run: audit.check"}` + "\n",
				notRun: []report.Degradation{{Subject: "forge.audit.check", Reason: "why: forge has no read for it", NotRun: true}},
			},
		},
		{
			name:     "a need with no read, such as files the plan cloned",
			controls: []check.Control{ctl("container", check.Need{Name: "files", Paths: []string{"/ci/*"}, Offline: true})},
			want:     want{controls: []string{"container.check"}},
		},
		{
			name:     "a need of the checks that already don't run isn't worth a line",
			controls: []check.Control{ctl("runners", pipeline, check.Optional(vars))},
			failed:   map[string]error{"pipeline": errors.New("boom"), "variables": errors.New("boom")},
			want: want{
				reads:  []string{"pipeline", "variables"},
				logs:   `{"level":"warn","message":"forge: pipeline isn't read (boom), so these checks don't run: runners.check"}` + "\n",
				notRun: []report.Degradation{{Subject: "forge.runners.check", Reason: "why: boom", NotRun: true}},
			},
		},
		{
			name:     "every check fails",
			controls: []check.Control{functions},
			failed:   map[string]error{"pipeline": errors.New("boom")},
			want: want{
				reads:  []string{"pipeline"},
				logs:   `{"level":"warn","message":"forge: pipeline isn't read (boom), so these checks don't run: functions.check"}` + "\n",
				notRun: []report.Degradation{{Subject: "forge.functions.check", Reason: "why: boom", NotRun: true}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var reads []string
			readOf := func(name string) NeedReader {
				return func(context.Context) error {
					mu.Lock()
					defer mu.Unlock()
					reads = append(reads, name)
					return tt.failed[name]
				}
			}
			var logs bytes.Buffer
			degraded := &Degraded{}
			in := Input{Log: zerolog.New(&logs), Degraded: degraded}
			got, err := ReadNeeds(t.Context(), in, "forge", tt.controls, map[string]NeedReader{
				"pipeline": readOf("pipeline"), "variables": readOf("variables"), "protections": readOf("protections"),
			}, func(err error) string { return "why: " + err.Error() })
			require.NoError(t, err)
			assert.Equal(t, tt.want.controls, checksOf(got))
			assert.ElementsMatch(t, tt.want.reads, reads)
			assert.Equal(t, tt.want.logs, logs.String())
			assert.Equal(t, tt.want.notRun, degraded.List())
		})
	}
}

func TestReadNeedsCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	var logs bytes.Buffer
	in := Input{Log: zerolog.New(&logs), Degraded: &Degraded{}}
	controls := []check.Control{ctl("protection", check.Need{Name: "protections"})}
	got, err := ReadNeeds(ctx, in, "forge", controls, map[string]NeedReader{
		"protections": func(ctx context.Context) error {
			cancel()
			return ctx.Err()
		},
	}, error.Error)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, got)
	assert.Empty(t, logs.String())
	assert.Empty(t, in.Degraded.List())
}

func TestDropUnread(t *testing.T) {
	t.Parallel()
	pipeline := check.Need{Name: "pipeline"}
	in := Input{Log: zerolog.Nop(), Degraded: &Degraded{}}
	controls := []check.Control{ctl("container", pipeline), ctl("tags", check.Optional(pipeline)), ctl("members")}
	kept := DropUnread(in, "forge", controls, map[string]error{"pipeline": errors.New("boom")}, error.Error)
	assert.Equal(t, []string{"tags.check", "members.check"}, checksOf(kept))
	assert.Equal(t, []report.Degradation{{Subject: "forge.container.check", Reason: "boom", NotRun: true}}, in.Degraded.List())
}
