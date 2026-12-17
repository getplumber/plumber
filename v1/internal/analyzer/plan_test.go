package analyzer

import (
	"bytes"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

var on = control.Toggle{Enabled: true}

func settingsCtl(name string) policy.Control {
	c := ctl(name, 1)
	c.Settings = true
	return c
}

func ctl(name string, checks int) policy.Control {
	c := policy.Control{Name: name}
	for range checks {
		c.Checks = append(c.Checks, policy.Check{Name: "check", Config: on})
	}
	return c
}

func analyzers(ran *[]string) []Analyzer {
	return []Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/w/"}, paths: []string{"/w/*"}, ran: ran,
			controls: []policy.Control{ctl("container", 1), ctl("workflow", 0), settingsCtl("protection")},
			findings: []finding.Finding{{Code: "ISSUE-102", File: "b"}}},
		fake{name: "gitlab", provider: "gitlab", paths: []string{"/ci"}, ran: ran,
			controls: []policy.Control{ctl("container", 1)}},
		fake{name: "mise", paths: []string{"/w/*", "mise.toml"}, ran: ran,
			controls: []policy.Control{ctl("mise", 1)},
			findings: []finding.Finding{{Code: "ISSUE-1001", File: "a"}}},
	}
}

func TestNewPlan(t *testing.T) {
	t.Parallel()
	type want struct {
		error     string
		analyzers []string
		paths     []string
		ran       []string
		logs      string
	}
	tests := []struct {
		name       string
		offline    bool
		only, skip []string
		want       want
	}{
		{
			name: "every applicable analyzer with a control on",
			want: want{
				analyzers: []string{"github", "mise"},
				paths:     []string{"/w/*", "mise.toml"},
				ran:       []string{"github.container", "github.protection", "mise.mise"},
			},
		},
		{
			name: "settings controls alone read no file",
			only: []string{"protection"},
			want: want{analyzers: []string{"github"}, ran: []string{"github.protection"}},
		},
		{
			name:    "offline, the settings controls don't run",
			offline: true,
			want: want{
				analyzers: []string{"github"},
				paths:     []string{"/w/*"},
				ran:       []string{"github.container"},
				logs:      `{"level":"info","message":"github: offline, the settings aren't read, so these controls don't run: protection"}` + "\n",
			},
		},
		{
			name:    "offline, a run of settings controls alone",
			offline: true,
			only:    []string{"github.protection"},
			want: want{
				logs: `{"level":"info","message":"github: offline, the settings aren't read, so these controls don't run: protection"}` + "\n",
			},
		},
		{
			name: "a control alone",
			only: []string{"container"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.container"}},
		},
		{
			name: "a control after its block",
			only: []string{"mise.mise"},
			want: want{analyzers: []string{"mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"mise.mise"}},
		},
		{
			name: "a skipped control",
			skip: []string{"github.container"},
			want: want{analyzers: []string{"github", "mise"}, paths: []string{"/w/*", "mise.toml"}, ran: []string{"github.protection", "mise.mise"}},
		},
		{
			name: "a skipped control of an analyzer that doesn't run",
			skip: []string{"gitlab.container", "mise"},
			want: want{analyzers: []string{"github"}, paths: []string{"/w/*"}, ran: []string{"github.container", "github.protection"}},
		},
		{
			name: "unknown names",
			only: []string{"bogus", "github.bogus", "bogus"},
			want: want{error: "unknown control names: bogus, github.bogus (valid: container, github.container, github.protection, github.workflow, gitlab.container, mise, mise.mise, protection, workflow)"},
		},
		{
			name: "a control of an analyzer that doesn't run",
			only: []string{"gitlab.container"},
			want: want{error: "controls that no analyzer of this run has: gitlab.container"},
		},
		{
			name: "a control turned off",
			only: []string{"workflow", "container"},
			want: want{error: "controls turned off in the configuration: workflow"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var ran []string
			var logs bytes.Buffer
			in := onGitHub
			if tt.offline {
				in = Input{Files: fstest.MapFS{"w/ci.yml": {}}}
			}
			in.Log = zerolog.New(&logs)
			p, err := NewPlan(analyzers(&ran), in, tt.only, tt.skip)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.analyzers, p.Analyzers())
			assert.Equal(t, tt.want.paths, p.Paths())
			_, err = p.Run(t.Context(), Input{Log: zerolog.Nop()})
			require.NoError(t, err)
			assert.Equal(t, tt.want.ran, ran)
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
}

func TestPlanRun(t *testing.T) {
	t.Parallel()
	p, err := NewPlan(analyzers(nil), onGitHub, nil, nil)
	require.NoError(t, err)
	got, err := p.Run(t.Context(), Input{})
	require.NoError(t, err)
	assert.Equal(t, []finding.Finding{
		{Code: "ISSUE-1001", Analyzer: "mise", File: "a"},
		{Code: "ISSUE-102", Analyzer: "github", File: "b"},
	}, got)
}

func TestPlanRunFails(t *testing.T) {
	t.Parallel()
	broken := fake{name: "github", controls: []policy.Control{ctl("container", 1)}, err: errors.New("boom")}
	p, err := NewPlan([]Analyzer{broken}, onGitHub, nil, nil)
	require.NoError(t, err)
	_, err = p.Run(t.Context(), Input{})
	require.EqualError(t, err, "github: boom")
}

func TestEmptyPlan(t *testing.T) {
	t.Parallel()
	p, err := NewPlan(analyzers(nil), onGitHub, nil, []string{"container", "protection", "mise"})
	require.NoError(t, err)
	assert.True(t, p.Empty())
	assert.Empty(t, p.Analyzers())
	got, err := p.Run(t.Context(), Input{})
	require.NoError(t, err)
	assert.Empty(t, got)
}
