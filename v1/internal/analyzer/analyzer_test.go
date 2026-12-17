package analyzer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

type fake struct {
	name, provider string
	markers, paths []string
	flags          []Flag
	controls       []policy.Control
	findings       []finding.Finding
	err            error
	ran            *[]string
}

func (f fake) Name() string               { return f.name }
func (f fake) Provider() string           { return f.provider }
func (f fake) Markers() []string          { return f.markers }
func (f fake) Paths() []string            { return f.paths }
func (f fake) Flags() []Flag              { return f.flags }
func (f fake) Controls() []policy.Control { return f.controls }

func (f fake) Run(_ context.Context, _ Input, controls []policy.Control) ([]finding.Finding, error) {
	if f.ran != nil {
		for _, c := range controls {
			*f.ran = append(*f.ran, f.name+"."+c.Name)
		}
	}
	return f.findings, f.err
}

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

func TestInputOffline(t *testing.T) {
	t.Parallel()
	assert.True(t, Input{}.Offline())
	assert.False(t, Input{Provider: forge("github")}.Offline())
}

func TestFound(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"mise.local.toml": {}, ".config/mise/conf.d/a.toml": {}, "ci/[a].yml": {}}
	tests := []struct {
		name     string
		patterns []string
		want     bool
	}{
		{name: "glob", patterns: []string{"/x.toml", "mise.*.toml"}, want: true},
		{name: "a file named like a glob", patterns: []string{"/ci/[a].yml"}, want: true},
		{name: "directory", patterns: []string{"/.config/mise/"}, want: true},
		{name: "missing directory", patterns: []string{"/mise-tasks/"}},
		{name: "bad pattern", patterns: []string{"["}},
		{name: "no pattern"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Found(fsys, tt.patterns...))
		})
	}
}

func TestExists(t *testing.T) {
	t.Parallel()
	fsys := fstest.MapFS{"a/b.yml": {}}
	assert.True(t, Exists(fsys, "x", "a"))
	assert.True(t, Exists(fsys, "a/b.yml"))
	assert.False(t, Exists(fsys, "x", "a/c"))
	assert.False(t, Exists(fsys))
}

type problems []string

func (p problems) Problems() []string { return p }

func TestEvaluate(t *testing.T) {
	t.Parallel()
	type want struct {
		logs string
	}
	tests := []struct {
		name string
		in   Input
		doc  problems
		want want
	}{
		{
			name: "problems logged",
			doc:  problems{"a.yml: x"},
			want: want{logs: `{"level":"warn","message":"a.yml: x"}` + "\n"},
		},
		{name: "remote, clean", in: Input{Provider: forge("github")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			tt.in.Log = zerolog.New(&logs)
			_, err := Evaluate(t.Context(), tt.in, "github", tt.doc, nil)
			require.EqualError(t, err, "no control to run")
			assert.Equal(t, tt.want.logs, logs.String())
		})
	}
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

var onGitHub = Input{Provider: forge("github")}

func TestApplicable(t *testing.T) {
	t.Parallel()
	all := []Analyzer{
		fake{name: "github", provider: "github", markers: []string{"/.github/workflows/"}},
		fake{name: "gitlab", provider: "gitlab", markers: []string{"/ci/main.yml"}},
		fake{name: "mise", markers: []string{"mise.toml", "/.config/mise/"}},
	}
	tests := []struct {
		name string
		in   Input
		want []string
	}{
		{name: "GitHub: its analyzers and those of any forge", in: onGitHub, want: []string{"github", "mise"}},
		{name: "GitLab", in: Input{Provider: forge("gitlab")}, want: []string{"gitlab", "mise"}},
		{name: "offline: the analyzers whose markers are there", in: Input{Files: fstest.MapFS{"ci/main.yml": {}, ".config/mise/config.toml": {}}}, want: []string{"gitlab", "mise"}},
		{name: "offline: no marker", in: Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, a := range Applicable(all, tt.in) {
				got = append(got, a.Name())
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	gh := fake{name: "github", markers: []string{"/.github/workflows/"}}
	gl := fake{name: "gitlab", markers: []string{"/ci/main.yml"}}
	mise := fake{name: "mise", markers: []string{"mise.toml", "/.mise/"}}
	settings := fake{name: "settings"}
	tests := []struct {
		name string
		all  []Analyzer
		want string
	}{
		{name: "none"},
		{name: "one", all: []Analyzer{gl, settings}, want: "gitlab (ci/main.yml)"},
		{name: "two", all: []Analyzer{gh, mise}, want: "github (.github/workflows) or mise (mise.toml, ...)"},
		{name: "three", all: []Analyzer{gh, gl, mise}, want: "github (.github/workflows), gitlab (ci/main.yml) or mise (mise.toml, ...)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Describe(tt.all))
		})
	}
}

func TestCheckRemoteFlags(t *testing.T) {
	t.Parallel()
	all := []Analyzer{
		fake{name: "a", flags: []Flag{{Name: "both"}}},
		fake{name: "b", flags: []Flag{{Name: "local", OfflineOnly: "a remote run reads its own"}}},
	}
	tests := []struct {
		name    string
		changed []string
		want    string
	}{
		{name: "no flag"},
		{name: "a flag that works remotely", changed: []string{"both"}},
		{name: "an offline-only flag", changed: []string{"both", "local"}, want: "--local works with --offline only: a remote run reads its own"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRemoteFlags(all, func(name string) bool { return slices.Contains(tt.changed, name) })
			if tt.want == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, tt.want)
		})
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
