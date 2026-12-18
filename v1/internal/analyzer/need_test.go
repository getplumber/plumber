package analyzer

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/policy"
)

func TestFetch(t *testing.T) {
	t.Parallel()
	pipeline := policy.Need{Name: "pipeline", Offline: true}
	vars := policy.Need{Name: "variables"}
	prot := policy.Need{Name: "protections"}
	container := ctl("container", 1, pipeline, policy.Optional(vars))
	functions := ctl("functions", 1, pipeline)
	protection := ctl("protection", 1, prot)
	approvals := ctl("approvals", 1, prot)
	all := []policy.Control{container, functions, protection, approvals}
	type want struct {
		controls []policy.Control
		reads    []string
		logs     string
	}
	tests := []struct {
		name     string
		controls []policy.Control
		failed   map[string]error
		want     want
	}{
		{
			name:     "each need of the controls is read once",
			controls: all,
			want:     want{controls: all, reads: []string{"pipeline", "protections", "variables"}},
		},
		{
			name:     "a need no control reads isn't read",
			controls: []policy.Control{functions},
			want:     want{controls: []policy.Control{functions}, reads: []string{"pipeline"}},
		},
		{
			name:     "a required need fails: its controls don't run, the others do",
			controls: all,
			failed:   map[string]error{"protections": errors.New("403 Forbidden")},
			want: want{
				controls: []policy.Control{container, functions},
				reads:    []string{"pipeline", "protections", "variables"},
				logs:     `{"level":"warn","message":"gitlab: protections isn't read (403 Forbidden), so these controls don't run: protection, approvals"}` + "\n",
			},
		},
		{
			name:     "an optional need fails: the control runs without it",
			controls: all,
			failed:   map[string]error{"variables": errors.New("timeout")},
			want: want{
				controls: all,
				reads:    []string{"pipeline", "protections", "variables"},
				logs:     `{"level":"warn","message":"gitlab: variables isn't read: timeout"}` + "\n",
			},
		},
		{
			name:     "a need with no read and no path fails",
			controls: []policy.Control{ctl("audit", 1, policy.Need{Name: "audit"})},
			want:     want{controls: []policy.Control{}, logs: `{"level":"warn","message":"gitlab: audit isn't read (gitlab has no read for it), so these controls don't run: audit"}` + "\n"},
		},
		{
			name:     "a need with no read, such as files the plan cloned",
			controls: []policy.Control{ctl("container", 1, workflows)},
			want:     want{controls: []policy.Control{ctl("container", 1, workflows)}},
		},
		{
			name:     "every control fails",
			controls: []policy.Control{functions},
			failed:   map[string]error{"pipeline": errors.New("boom")},
			want: want{
				controls: []policy.Control{},
				reads:    []string{"pipeline"},
				logs:     `{"level":"warn","message":"gitlab: pipeline isn't read (boom), so these controls don't run: functions"}` + "\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var reads []string
			read := func(name string) Read {
				return func(context.Context) error {
					mu.Lock()
					defer mu.Unlock()
					reads = append(reads, name)
					return tt.failed[name]
				}
			}
			var logs bytes.Buffer
			in := Input{Log: zerolog.New(&logs), Provider: forge("gitlab")}
			got := Fetch(t.Context(), in, "gitlab", tt.controls, map[string]Read{
				"pipeline": read("pipeline"), "variables": read("variables"), "protections": read("protections"),
			})
			assert.Equal(t, tt.want.controls, got)
			assert.ElementsMatch(t, tt.want.reads, reads)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}
